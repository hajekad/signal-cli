package org.asamk.signal.manager.helper;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import org.asamk.signal.manager.Manager;
import org.asamk.signal.manager.api.CallInfo;
import org.asamk.signal.manager.api.GroupIdV2;
import org.asamk.signal.manager.storage.groups.GroupInfoV2;
import org.asamk.signal.manager.api.MessageEnvelope;
import org.asamk.signal.manager.api.TurnServer;
import org.asamk.signal.manager.internal.SignalDependencies;
import org.asamk.signal.manager.storage.SignalAccount;
import org.asamk.signal.manager.storage.recipients.RecipientId;
import org.asamk.signal.manager.util.Utils;
import org.signal.libsignal.protocol.IdentityKey;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.whispersystems.signalservice.api.messages.SendMessageResult;
import org.whispersystems.signalservice.api.messages.calls.AnswerMessage;
import org.whispersystems.signalservice.api.messages.calls.BusyMessage;
import org.whispersystems.signalservice.api.messages.SignalServiceDataMessage;
import org.whispersystems.signalservice.api.messages.calls.HangupMessage;
import org.whispersystems.signalservice.api.messages.calls.IceUpdateMessage;
import org.whispersystems.signalservice.api.messages.calls.OfferMessage;
import org.whispersystems.signalservice.api.messages.calls.OpaqueMessage;
import org.whispersystems.signalservice.api.messages.calls.SignalServiceCallMessage;
import org.whispersystems.signalservice.api.push.exceptions.ProofRequiredException;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

import static org.asamk.signal.manager.util.Utils.callIdUnsigned;
import static org.asamk.signal.manager.util.Utils.handleResponseException;

/**
 * Manages active voice calls: tracks state, spawns/monitors the signal-call-tunnel
 * subprocess, routes incoming call messages, and handles timeouts.
 */
public class CallManager implements AutoCloseable {

    private static final Logger logger = LoggerFactory.getLogger(CallManager.class);
    private static final long RING_TIMEOUT_MS = 60_000;
    /** Signal's group call server (SFU). */
    private static final String SFU_URL = "https://sfu.voip.signal.org";
    private static final ObjectMapper mapper = new ObjectMapper();

    private final Context context;
    private final SignalAccount account;
    private final SignalDependencies dependencies;
    private final Map<Long, CallState> activeCalls = new ConcurrentHashMap<>();
    private final List<Manager.CallEventListener> callEventListeners = new CopyOnWriteArrayList<>();
    private final ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
        var t = new Thread(r, "call-timeout-scheduler");
        t.setDaemon(true);
        return t;
    });

    public CallManager(final Context context) {
        this.context = context;
        this.account = context.getAccount();
        this.dependencies = context.getDependencies();
    }

    public void addCallEventListener(Manager.CallEventListener listener) {
        callEventListeners.add(listener);
    }

    public void removeCallEventListener(Manager.CallEventListener listener) {
        callEventListeners.remove(listener);
    }

    private void fireCallEvent(CallState state, String reason) {
        var callInfo = state.toCallInfo(account.getRecipientAddressResolver());
        for (var listener : callEventListeners) {
            try {
                listener.handleCallEvent(callInfo, reason);
            } catch (Throwable e) {
                logger.warn("Call event listener failed, ignoring", e);
            }
        }
    }

    public CallInfo startOutgoingCall(
            final RecipientId recipientId
    ) throws IOException {
        var callId = generateCallId();
        var recipientAddress = account.getRecipientAddressResolver().resolveRecipientAddress(recipientId);

        var state = new CallState(callId, CallInfo.State.RINGING_OUTGOING, recipientId, null, true);
        // No numbers, UUIDs or call payloads in logs (they end up in the journal)
        logger.debug("Starting outgoing call {}", callIdUnsigned(callId));
        activeCalls.put(callId, state);
        dependencies.getAuthenticatedSignalWebSocket().registerKeepAliveToken("call" + callId);
        dependencies.getUnauthenticatedSignalWebSocket().registerKeepAliveToken("call" + callId);
        fireCallEvent(state, null);

        // Spawn call tunnel binary and connect control channel
        spawnMediaTunnel(state);

        // Fetch TURN servers
        var turnServers = getTurnServers();

        // Send createOutgoingCall + proceed via control channel
        var createMsg = mapper.createObjectNode();
        createMsg.put("type", "createOutgoingCall");
        createMsg.put("callId", Utils.callIdUnsigned(callId));
        createMsg.put("peerId", recipientAddress.toString());
        sendControlMessage(state, writeJson(createMsg));
        sendProceed(state, callId, turnServers);

        // Schedule ring timeout
        scheduler.schedule(() -> handleRingTimeout(callId), RING_TIMEOUT_MS, TimeUnit.MILLISECONDS);

        logger.debug("Started outgoing call {}", callIdUnsigned(callId));
        return state.toCallInfo(account.getRecipientAddressResolver());
    }

    public CallInfo acceptIncomingCall(final long callId) throws IOException {
        final var state = getActiveCall(callId);
        if (state.state != CallInfo.State.RINGING_INCOMING) {
            throw new IOException("Call "
                    + callId
                    + " is not in RINGING_INCOMING state (current: "
                    + state.state
                    + ")");
        }

        if (state.groupId != null) {
            state.state = CallInfo.State.CONNECTING;
            joinGroupCall(state);
            fireCallEvent(state, null);
            logger.debug("Joining group call {}", callIdUnsigned(callId));
            return state.toCallInfo(account.getRecipientAddressResolver());
        }

        // Defer the accept until the tunnel reports Ringing state.
        // Sending accept too early (while RingRTC is in ConnectingBeforeAccepted)
        // causes it to be silently dropped.
        state.acceptPending = true;
        // If the tunnel is already in Ringing state, send immediately
        sendAcceptIfReady(state);

        state.state = CallInfo.State.CONNECTING;
        fireCallEvent(state, null);

        logger.debug("Accepted incoming call {}", callIdUnsigned(callId));
        return state.toCallInfo(account.getRecipientAddressResolver());
    }

    public void hangupCall(final long callId) throws IOException {
        getActiveCall(callId);
        endCall(callId, "local_hangup");
    }

    public SendMessageResult rejectCall(final long callId) throws IOException {
        final var callState = getActiveCall(callId);
        if (callState.groupId != null) {
            endCall(callId, "rejected");
            return SendMessageResult.success(context.getRecipientHelper()
                    .resolveSignalServiceAddress(callState.recipientId), List.of(), false, false, 0, java.util.Optional.empty());
        }

        final var result = sendBusyMessage(callState.callId, callState.recipientId, callState.deviceId);

        endCall(callId, "rejected");
        return result;
    }

    public List<CallInfo> listActiveCalls() {
        return activeCalls.values()
                .stream()
                .map((CallState callState) -> callState.toCallInfo(account.getRecipientAddressResolver()))
                .toList();
    }

    public List<TurnServer> getTurnServers() throws IOException {
        try {
            var turnServerList = handleResponseException(dependencies.getCallingApi().getTurnServerInfo());
            return turnServerList.stream()
                    .map(info -> new TurnServer(info.getUsername(), info.getPassword(), info.getUrls()))
                    .toList();
        } catch (Throwable e) {
            logger.warn("Failed to get TURN server info, returning empty list", e);
            return List.of();
        }
    }

    // --- Group calls ---

    /**
     * Start a call in a group and ring its members once joined.
     */
    public CallInfo startGroupCall(final GroupIdV2 groupId) throws IOException {
        if (findGroupCall(groupId) != null) {
            throw new IOException("Already in a call in this group");
        }
        var callId = generateCallId();
        var state = new CallState(callId, CallInfo.State.CONNECTING, account.getSelfRecipientId(), null, true);
        state.groupId = groupId;
        state.ringOnJoin = true;
        activeCalls.put(callId, state);
        dependencies.getAuthenticatedSignalWebSocket().registerKeepAliveToken("call" + callId);
        joinGroupCall(state);
        fireCallEvent(state, null);
        return state.toCallInfo(account.getRecipientAddressResolver());
    }

    /**
     * Someone started or joined a call in a group: it rings here, unless we're already in it.
     */
    public void handleGroupCallUpdate(final GroupIdV2 groupId, final RecipientId sender) {
        if (callEventListeners.isEmpty() || findGroupCall(groupId) != null) {
            return;
        }
        if (!(context.getGroupHelper().getGroup(groupId) instanceof GroupInfoV2 group) || !group.isMember(
                account.getSelfRecipientId())) {
            return;
        }
        var callId = generateCallId();
        var state = new CallState(callId, CallInfo.State.RINGING_INCOMING, sender, null, false);
        state.groupId = groupId;
        activeCalls.put(callId, state);
        logger.debug("Group call ringing: call {}", callIdUnsigned(callId));
        fireCallEvent(state, null);
        scheduler.schedule(() -> handleRingTimeout(callId), RING_TIMEOUT_MS, TimeUnit.MILLISECONDS);
    }

    /**
     * A RingRTC call message (group rings, media keys): forwarded to every group call, and a
     * ring for a group makes its call ring here.
     */
    public void handleIncomingOpaque(
            final RecipientId sender,
            final int deviceId,
            final byte[] opaque,
            final long ageMs
    ) {
        if (opaque == null) {
            return;
        }
        byte[] senderUuid;
        try {
            var address = context.getRecipientHelper().resolveSignalServiceAddress(sender);
            senderUuid = org.signal.core.util.UuidUtil.toByteArray(address.getServiceId().getRawUuid());
        } catch (Exception e) {
            logger.debug("Call message from an unresolvable sender, ignoring");
            return;
        }
        for (var state : activeCalls.values()) {
            if (state.groupId == null) {
                continue;
            }
            var msg = mapper.createObjectNode();
            msg.put("type", "receivedCallMessage");
            msg.put("senderUuid", java.util.Base64.getEncoder().encodeToString(senderUuid));
            msg.put("senderDeviceId", deviceId);
            msg.put("opaque", java.util.Base64.getEncoder().encodeToString(opaque));
            msg.put("age", Math.max(0, ageMs));
            sendControlMessage(state, writeJson(msg));
        }
        var ring = RingIntention.parse(opaque);
        if (ring == null || ring.groupId() == null) {
            return;
        }
        var groupId = new GroupIdV2(ring.groupId());
        if (ring.cancelled()) {
            var state = findGroupCall(groupId);
            if (state != null && state.state == CallInfo.State.RINGING_INCOMING) {
                endCall(state.callId, "ring_cancelled");
            }
        } else {
            handleGroupCallUpdate(groupId, sender);
        }
    }

    private CallState findGroupCall(final GroupIdV2 groupId) {
        return activeCalls.values()
                .stream()
                .filter(c -> groupId.equals(c.groupId))
                .findFirst()
                .orElse(null);
    }

    private void joinGroupCall(final CallState state) throws IOException {
        if (!(context.getGroupHelper().getGroup(state.groupId) instanceof GroupInfoV2 group)) {
            throw new IOException("Not a group we're in");
        }
        spawnMediaTunnel(state);
        var join = mapper.createObjectNode();
        join.put("type", "joinGroup");
        join.put("groupId", java.util.Base64.getEncoder().encodeToString(state.groupId.serialize()));
        join.put("sfuUrl", SFU_URL);
        join.put("membershipProof", membershipProof(group));
        putMembers(join, group);
        sendControlMessage(state, writeJson(join));
    }

    private String membershipProof(final GroupInfoV2 group) throws IOException {
        var token = context.getGroupV2Helper().getGroupCallMembershipToken(group);
        return java.util.Base64.getEncoder().encodeToString(token.getBytes(StandardCharsets.UTF_8));
    }

    private void putMembers(final ObjectNode node, final GroupInfoV2 group) {
        var members = node.putArray("members");
        for (var member : context.getGroupV2Helper().getGroupCallMembers(group)) {
            var m = members.addObject();
            m.put("userId", java.util.Base64.getEncoder().encodeToString(member[0]));
            m.put("memberId", java.util.Base64.getEncoder().encodeToString(member[1]));
        }
    }

    /** The tunnel asked for a fresh membership proof or the member list. */
    private void answerGroupRequest(final CallState state, final String what) {
        if (state.groupId == null
                || !(context.getGroupHelper().getGroup(state.groupId) instanceof GroupInfoV2 group)) {
            return;
        }
        try {
            var msg = mapper.createObjectNode();
            if ("membershipProof".equals(what)) {
                msg.put("type", "membershipProof");
                msg.put("membershipProof", membershipProof(group));
            } else {
                msg.put("type", "groupMembers");
                putMembers(msg, group);
            }
            sendControlMessage(state, writeJson(msg));
        } catch (IOException e) {
            logger.warn("Failed to answer the group call's {} request", what, e);
        }
    }

    private void sendCallMessageFromTunnel(final CallState state, final com.fasterxml.jackson.databind.JsonNode json) {
        var opaque = java.util.Base64.getDecoder().decode(json.get("opaque").asText());
        var urgency = json.path("urgent").asBoolean(false)
                ? OpaqueMessage.Urgency.HANDLE_IMMEDIATELY
                : OpaqueMessage.Urgency.DROPPABLE;
        var recipients = new ArrayList<RecipientId>();
        boolean toGroup = "sendCallMessageToGroup".equals(json.get("type").asText());
        if (json.has("recipientUuid")) {
            recipients.add(recipientForUuid(json.get("recipientUuid").asText()));
        } else if (json.has("recipientUuids") && !json.get("recipientUuids").isEmpty()) {
            for (var r : json.get("recipientUuids")) {
                recipients.add(recipientForUuid(r.asText()));
            }
        } else if (state.groupId != null
                && context.getGroupHelper().getGroup(state.groupId) instanceof GroupInfoV2 group) {
            recipients.addAll(group.getMemberRecipientIds());
        }
        recipients.remove(account.getSelfRecipientId());
        var message = toGroup && state.groupId != null
                ? SignalServiceCallMessage.forOutgoingGroupOpaque(state.groupId.serialize(),
                System.currentTimeMillis(),
                new OpaqueMessage(opaque, urgency),
                null)
                : SignalServiceCallMessage.forOpaque(new OpaqueMessage(opaque, urgency), null);
        for (var recipient : recipients) {
            if (recipient == null) {
                continue;
            }
            var result = context.getSendHelper().sendCallMessage(message, recipient);
            if (!result.isSuccess()) {
                logSendMessageResult(result);
            }
        }
    }

    /**
     * Tell the group a call is going on (what Signal apps send when they start or join one), so
     * members see it in the chat and can join. Once per era.
     */
    private void announceGroupCall(final CallState state, final String eraId) {
        if (state.groupId == null || eraId.isEmpty() || eraId.equals(state.announcedEra)) {
            return;
        }
        state.announcedEra = eraId;
        try {
            var message = SignalServiceDataMessage.newBuilder()
                    .withGroupCallUpdate(new SignalServiceDataMessage.GroupCallUpdate(eraId));
            context.getSendHelper().sendAsGroupMessage(message, state.groupId, false, java.util.Optional.empty(), false);
        } catch (Exception e) {
            logger.warn("Announcing a group call failed: {}", e.getMessage());
        }
    }

    private RecipientId recipientForUuid(final String base64) {
        try {
            var bytes = java.util.Base64.getDecoder().decode(base64);
            var uuid = org.signal.core.util.UuidUtil.parseOrThrow(bytes);
            return account.getRecipientResolver()
                    .resolveRecipient(org.signal.core.models.ServiceId.ACI.from(uuid));
        } catch (Exception e) {
            logger.debug("Bad recipient in a call message", e);
            return null;
        }
    }

    /** The ring part of a RingRTC CallMessage protobuf (field 2: RingIntention). */
    record RingIntention(byte[] groupId, boolean cancelled, long ringId) {

        static RingIntention parse(final byte[] callMessage) {
            try {
                var ring = field(callMessage, 2);
                if (ring == null) {
                    return null;
                }
                byte[] groupId = null;
                boolean cancelled = false;
                long ringId = 0;
                var r = new java.io.ByteArrayInputStream(ring);
                while (r.available() > 0) {
                    long key = varint(r);
                    int number = (int) (key >>> 3), wire = (int) (key & 7);
                    switch (wire) {
                        case 0 -> {
                            long v = varint(r);
                            if (number == 2) cancelled = v == 1;
                        }
                        case 1 -> {
                            var b = r.readNBytes(8);
                            if (number == 3) ringId = java.nio.ByteBuffer.wrap(b).order(java.nio.ByteOrder.LITTLE_ENDIAN).getLong();
                        }
                        case 2 -> {
                            var b = r.readNBytes((int) varint(r));
                            if (number == 1) groupId = b;
                        }
                        case 5 -> r.readNBytes(4);
                        default -> {
                            return null;
                        }
                    }
                }
                return new RingIntention(groupId, cancelled, ringId);
            } catch (Exception e) {
                return null;
            }
        }

        /** A length-delimited top-level field of a protobuf message, or null. */
        private static byte[] field(final byte[] message, final int wanted) throws IOException {
            var r = new java.io.ByteArrayInputStream(message);
            while (r.available() > 0) {
                long key = varint(r);
                int number = (int) (key >>> 3), wire = (int) (key & 7);
                switch (wire) {
                    case 0 -> varint(r);
                    case 1 -> r.readNBytes(8);
                    case 2 -> {
                        var b = r.readNBytes((int) varint(r));
                        if (number == wanted) return b;
                    }
                    case 5 -> r.readNBytes(4);
                    default -> {
                        return null;
                    }
                }
            }
            return null;
        }

        private static long varint(final java.io.InputStream r) throws IOException {
            long result = 0;
            for (int shift = 0; shift < 64; shift += 7) {
                int b = r.read();
                if (b < 0) throw new IOException("truncated");
                result |= (long) (b & 0x7f) << shift;
                if ((b & 0x80) == 0) return result;
            }
            throw new IOException("varint too long");
        }
    }

    // --- Incoming call message handling ---

    public void handleIncomingOffer(
            final RecipientId recipientId,
            final int deviceId,
            final long callId,
            final MessageEnvelope.Call.Offer.Type type,
            final byte[] opaque
    ) {
        if (callEventListeners.isEmpty()) {
            logger.debug("Ignoring incoming offer for call {}: no call event listeners registered",
                    callIdUnsigned(callId));
            return;
        }

        var senderAddress = account.getRecipientAddressResolver()
                .resolveRecipientAddress(recipientId)
                .toApiRecipientAddress();

        logger.debug("Incoming offer opaque ({} bytes)", opaque == null ? 0 : opaque.length);

        var state = new CallState(callId, CallInfo.State.RINGING_INCOMING, recipientId, deviceId, false);
        state.isVideo = type == MessageEnvelope.Call.Offer.Type.VIDEO_CALL;
        logger.debug("Starting incoming call {}", callIdUnsigned(callId));
        activeCalls.put(callId, state);

        // Spawn call tunnel binary immediately
        spawnMediaTunnel(state);

        // Get identity keys for the receivedOffer message
        // Use raw 32-byte Curve25519 public key (without 0x05 DJB prefix) to match Signal Android
        byte[] localIdentityKey = getRawIdentityKeyBytes(account.getAciIdentityKeyPair().getPublicKey());
        byte[] remoteIdentityKey = getRemoteIdentityKey(state);

        // Fetch TURN servers
        List<TurnServer> turnServers;
        try {
            turnServers = getTurnServers();
        } catch (IOException e) {
            logger.warn("Failed to get TURN servers for incoming call {}", callIdUnsigned(callId), e);
            turnServers = List.of();
        }

        // Send receivedOffer to subprocess
        var offerMsg = mapper.createObjectNode();
        offerMsg.put("type", "receivedOffer");
        offerMsg.put("callId", Utils.callIdUnsigned(callId));
        offerMsg.put("peerId", senderAddress.toString());
        offerMsg.put("senderDeviceId", deviceId);
        offerMsg.put("opaque", java.util.Base64.getEncoder().encodeToString(opaque));
        offerMsg.put("age", 0);
        offerMsg.put("callMediaType", state.isVideo ? "video" : "audio");
        offerMsg.put("senderIdentityKey", java.util.Base64.getEncoder().encodeToString(remoteIdentityKey));
        offerMsg.put("receiverIdentityKey", java.util.Base64.getEncoder().encodeToString(localIdentityKey));
        sendControlMessage(state, writeJson(offerMsg));

        // Send proceed with TURN servers
        sendProceed(state, callId, turnServers);

        fireCallEvent(state, null);

        // Schedule ring timeout
        scheduler.schedule(() -> handleRingTimeout(callId), RING_TIMEOUT_MS, TimeUnit.MILLISECONDS);

        logger.debug("Incoming call {}", callIdUnsigned(callId));
    }

    public void handleIncomingAnswer(final long callId, final int deviceId, final byte[] opaque) {
        var state = activeCalls.get(callId);
        if (state == null) {
            logger.warn("Received answer for unknown call {}", callIdUnsigned(callId));
            return;
        }

        // Get identity keys
        // Use raw 32-byte Curve25519 public key (without 0x05 DJB prefix) to match Signal Android
        byte[] localIdentityKey = getRawIdentityKeyBytes(account.getAciIdentityKeyPair().getPublicKey());
        byte[] remoteIdentityKey = getRemoteIdentityKey(state);

        // Forward raw opaque to subprocess
        var answerMsg = mapper.createObjectNode();
        answerMsg.put("type", "receivedAnswer");
        answerMsg.put("opaque", java.util.Base64.getEncoder().encodeToString(opaque));
        answerMsg.put("senderDeviceId", deviceId);
        answerMsg.put("senderIdentityKey", java.util.Base64.getEncoder().encodeToString(remoteIdentityKey));
        answerMsg.put("receiverIdentityKey", java.util.Base64.getEncoder().encodeToString(localIdentityKey));
        sendControlMessage(state, writeJson(answerMsg));

        state.deviceId = deviceId;
        state.state = CallInfo.State.CONNECTING;
        fireCallEvent(state, null);

        logger.debug("Received answer for call {}", callIdUnsigned(callId));
    }

    public void handleIncomingIceCandidate(final long callId, final byte[] opaque, final int deviceId) {
        var state = activeCalls.get(callId);
        if (state == null) {
            logger.debug("Received ICE candidate for unknown call {}", callIdUnsigned(callId));
            return;
        }

        // Forward to subprocess as receivedIce
        var iceMsg = mapper.createObjectNode();
        iceMsg.put("type", "receivedIce");
        iceMsg.put("senderDeviceId", deviceId);
        var candidates = iceMsg.putArray("candidates");
        candidates.add(java.util.Base64.getEncoder().encodeToString(opaque));
        sendControlMessage(state, writeJson(iceMsg));
        logger.debug("Forwarded ICE candidate to tunnel for call {}", callIdUnsigned(callId));
    }

    public void handleIncomingHangup(final long callId) {
        if (callEventListeners.isEmpty() && !activeCalls.containsKey(callId)) {
            return;
        }
        endCall(callId, "remote_hangup");
    }

    public void handleIncomingBusy(final long callId) {
        if (callEventListeners.isEmpty() && !activeCalls.containsKey(callId)) {
            return;
        }
        endCall(callId, "remote_busy");
    }

    // --- Internal helpers ---

    private CallState getActiveCall(final long callId) throws IOException {
        var state = activeCalls.get(callId);
        if (state == null) {
            throw new IOException("No active call with id " + callIdUnsigned(callId));
        }
        return state;
    }

    private SendMessageResult sendBusyMessage(final long callId, final RecipientId recipientId, final int deviceId) {
        var busyMessage = new BusyMessage(callId);
        var callMessage = SignalServiceCallMessage.forBusy(busyMessage, deviceId);
        return context.getSendHelper().sendCallMessage(callMessage, recipientId);
    }

    private void sendControlMessage(CallState state, String json) {
        if (state.controlWriter == null) {
            logger.debug("Queueing a control message for call {} (not yet connected)",
                    callIdUnsigned(state.callId));
            state.pendingControlMessages.add(json);
            return;
        }
        state.controlWriter.println(json);
    }

    private void sendProceed(CallState state, long callId, List<TurnServer> turnServers) {
        var proceedMsg = mapper.createObjectNode();
        proceedMsg.put("type", "proceed");
        proceedMsg.put("callId", Utils.callIdUnsigned(callId));
        proceedMsg.put("hideIp", false);
        var iceServers = proceedMsg.putArray("iceServers");
        for (var ts : turnServers) {
            var server = iceServers.addObject();
            server.put("username", ts.username());
            server.put("password", ts.password());
            var urls = server.putArray("urls");
            for (var url : ts.urls()) {
                urls.add(url);
            }
        }
        sendControlMessage(state, writeJson(proceedMsg));
    }

    private void spawnMediaTunnel(CallState state) {
        try {
            var command = new ArrayList<>(List.of(findTunnelBinary()));

            var processBuilder = new ProcessBuilder(command);
            // Keep stdout and stderr separate: stdout = control protocol, stderr = logging
            processBuilder.redirectErrorStream(false);
            var process = processBuilder.start();

            state.tunnelProcess = process;

            // Write config JSON to stdin, then keep stdin open for control messages
            var config = buildConfig(state);
            var stdinStream = process.getOutputStream();
            stdinStream.write(config.getBytes(StandardCharsets.UTF_8));
            stdinStream.write('\n');
            stdinStream.flush();

            // stdin is the control write channel
            state.controlWriter = new PrintWriter(new OutputStreamWriter(stdinStream, StandardCharsets.UTF_8), true);

            // Flush any pending control messages
            for (var msg : state.pendingControlMessages) {
                state.controlWriter.println(msg);
            }
            state.pendingControlMessages.clear();

            // If accept was deferred, send it now
            sendAcceptIfReady(state);

            // Read control events from subprocess stdout
            Thread.ofVirtual()
                    .name("control-read-" + callIdUnsigned(state.callId))
                    .start(() -> readControlEvents(state, process.getInputStream()));

            // Drain subprocess stderr to prevent pipe buffer deadlock
            Thread.ofVirtual().name("tunnel-stderr-" + callIdUnsigned(state.callId)).start(() -> {
                try (var reader = new BufferedReader(new InputStreamReader(process.getErrorStream(),
                        StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = reader.readLine()) != null) {
                        logger.debug("[tunnel-{}] {}", callIdUnsigned(state.callId), line);
                    }
                } catch (IOException ignored) {
                }
            });

            // Monitor process exit
            process.onExit().thenAcceptAsync(p -> {
                logger.debug("Tunnel for call {} exited with code {}", callIdUnsigned(state.callId), p.exitValue());
                if (activeCalls.containsKey(state.callId)) {
                    endCall(state.callId, "tunnel_exit");
                }
            });

            logger.debug("Spawned signal-call-tunnel for call {}", callIdUnsigned(state.callId));
        } catch (Exception e) {
            logger.error("Failed to spawn tunnel for call {}", callIdUnsigned(state.callId), e);
            endCall(state.callId, "tunnel_spawn_error");
        }
    }

    private String findTunnelBinary() {
        // Check environment variable first
        var envPath = System.getenv("SIGNAL_CALL_TUNNEL_BIN");
        if (envPath != null && !envPath.isEmpty()) {
            return envPath;
        }

        // Check relative to the signal-cli installation directory
        try {
            var codeSource = CallManager.class.getProtectionDomain().getCodeSource();
            if (codeSource != null) {
                var jarPath = Path.of(codeSource.getLocation().toURI());
                var binPath = tunnelBinaryFromCodeSourcePath(jarPath);
                if (Files.isExecutable(binPath)) {
                    return binPath.toString();
                }
            }
        } catch (Exception e) {
            logger.debug("Failed to determine install dir from code source", e);
        }

        // Fall back to PATH
        return "signal-call-tunnel";
    }

    /**
     * Resolves the expected tunnel binary path from a code source path.
     * The code source (jar or class dir) is expected to be in {@code <install>/lib/},
     * so we go up two levels to reach the install root, then look for
     * {@code bin/signal-call-tunnel}.
     */
    static Path tunnelBinaryFromCodeSourcePath(Path codeSourcePath) {
        var installDir = codeSourcePath.getParent().getParent();
        return installDir.resolve("bin").resolve("signal-call-tunnel");
    }

    private String buildConfig(CallState state) {
        return buildConfig(state, account.getDeviceId());
    }

    static String buildConfig(CallState state, int localDeviceId) {
        var config = mapper.createObjectNode();
        config.put("call_id", Utils.callIdUnsigned(state.callId));
        config.put("is_outgoing", state.isOutgoing);
        config.put("local_device_id", localDeviceId);
        return writeJson(config);
    }

    private void readControlEvents(CallState state, java.io.InputStream inputStream) {
        try (var reader = new BufferedReader(new InputStreamReader(inputStream, StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty()) continue;
                logger.debug("Control event for call {}", callIdUnsigned(state.callId));

                try {
                    var json = mapper.readTree(line);
                    var type = json.has("type") ? json.get("type").asText() : "";

                    switch (type) {
                        case "ready" -> {
                            if (json.has("inputDeviceName")) {
                                state.inputDeviceName = json.get("inputDeviceName").asText();
                            }
                            if (json.has("outputDeviceName")) {
                                state.outputDeviceName = json.get("outputDeviceName").asText();
                            }
                            logger.debug("Tunnel ready for call {}: input={}, output={}",
                                    callIdUnsigned(state.callId),
                                    state.inputDeviceName,
                                    state.outputDeviceName);
                        }
                        case "sendOffer" -> {
                            var opaqueB64 = json.get("opaque").asText();
                            var opaque = java.util.Base64.getDecoder().decode(opaqueB64);
                            logSendMessageResult(sendOfferViaSignal(state, opaque));
                        }
                        case "sendAnswer" -> {
                            var opaqueB64 = json.get("opaque").asText();
                            var opaque = java.util.Base64.getDecoder().decode(opaqueB64);
                            logSendMessageResult(sendAnswerViaSignal(state, opaque));
                        }
                        case "sendIce" -> {
                            var candidatesArr = json.get("candidates");
                            var opaqueList = new ArrayList<byte[]>();
                            for (var c : candidatesArr) {
                                opaqueList.add(java.util.Base64.getDecoder().decode(c.get("opaque").asText()));
                            }
                            logSendMessageResult(sendIceViaSignal(state, opaqueList));
                        }
                        case "sendHangup" -> {
                            // RingRTC wants us to send a hangup message via Signal protocol.
                            // This is NOT a local state change — local state is handled by stateChange events.
                            var hangupType = json.has("hangupType")
                                    ? json.get("hangupType").asText("normal")
                                    : "normal";
                            // Skip multi-device hangup types — signal-cli is single-device,
                            // and sending these to the remote peer causes it to terminate the call.
                            if (hangupType.contains("onanotherdevice")) {
                                logger.debug("Ignoring multi-device hangup type: {}", hangupType);
                            } else {
                                logSendMessageResult(sendHangupViaSignal(state, hangupType));
                            }
                        }
                        case "sendCallMessage", "sendCallMessageToGroup" -> sendCallMessageFromTunnel(state, json);
                        case "request" -> answerGroupRequest(state, json.path("what").asText(""));
                        case "groupCallEra" -> announceGroupCall(state, json.path("eraId").asText(""));
                        case "sendBusy" -> {
                            logSendMessageResult(sendBusyViaSignal(state));
                        }
                        case "stateChange" -> {
                            var ringrtcState = json.get("state").asText();
                            var reason = json.has("reason") ? json.get("reason").asText(null) : null;
                            handleStateChange(state, ringrtcState, reason);
                        }
                        case "error" -> {
                            var message = json.has("message") ? json.get("message").asText("unknown") : "unknown";
                            logger.error("Tunnel error for call {}: {}", callIdUnsigned(state.callId), message);
                            endCall(state.callId, "tunnel_error");
                        }
                        default -> {
                            logger.debug("Unknown control event type '{}' for call {}",
                                    type,
                                    callIdUnsigned(state.callId));
                        }
                    }
                } catch (Exception e) {
                    logger.warn("Failed to parse control event JSON for call {}: {}",
                            callIdUnsigned(state.callId),
                            e.getMessage());
                }
            }
        } catch (IOException e) {
            logger.debug("Control read ended for call {}: {}", callIdUnsigned(state.callId), e.getMessage());
        }
    }

    private void handleStateChange(CallState state, String ringrtcState, String reason) {
        if (ringrtcState.startsWith("Incoming")) {
            // Don't downgrade if we've already accepted
            if (state.state == CallInfo.State.CONNECTING) return;
            state.state = CallInfo.State.RINGING_INCOMING;
        } else if (ringrtcState.startsWith("Outgoing")) {
            state.state = CallInfo.State.RINGING_OUTGOING;
        } else if ("Ringing".equals(ringrtcState)) {
            // Tunnel is now ready to accept — flush deferred accept if pending
            state.tunnelRinging = true;
            sendAcceptIfReady(state);
            return;
        } else if ("Connected".equals(ringrtcState)) {
            if (state.state == CallInfo.State.CONNECTED) {
                return;
            }
            state.state = CallInfo.State.CONNECTED;
            if (state.ringOnJoin) {
                state.ringOnJoin = false;
                var ring = mapper.createObjectNode();
                ring.put("type", "ring");
                sendControlMessage(state, writeJson(ring));
            }
        } else if ("Connecting".equals(ringrtcState)) {
            state.state = CallInfo.State.RECONNECTING;
        } else if ("Ended".equals(ringrtcState) || "Rejected".equals(ringrtcState)) {
            endCall(state.callId, reason != null ? reason : ringrtcState.toLowerCase());
            return;
        } else if ("Concluded".equals(ringrtcState)) {
            // Cleanup, no-op
            return;
        }
        fireCallEvent(state, reason);
    }

    public static void logSendMessageResult(SendMessageResult result) {
        // Which recipient stays out of the logs
        var identifier = "a recipient";
        if (result.getProofRequiredFailure() != null) {
            final var failure = result.getProofRequiredFailure();
            logger.warn(
                    "CAPTCHA proof required for sending to \"{}\", available options \"{}\" with challenge token \"{}\", or wait \"{}\" seconds.\n",
                    identifier,
                    failure.getOptions()
                            .stream()
                            .map(ProofRequiredException.Option::toString)
                            .collect(Collectors.joining(", ")),
                    failure.getToken(),
                    failure.getRetryAfterSeconds());
        } else if (result.isNetworkFailure()) {
            logger.warn("Network failure for \"{}\"", identifier);
        } else if (result.getRateLimitFailure() != null) {
            logger.warn("Rate limit failure for \"{}\"", identifier);
        } else if (result.isUnregisteredFailure()) {
            logger.warn("Unregistered user \"{}\"", identifier);
        } else if (result.getIdentityFailure() != null) {
            logger.warn("Untrusted Identity for \"{}\"", identifier);
        }
    }

    private void sendAcceptIfReady(CallState state) {
        if (state.acceptPending && state.tunnelRinging && state.controlWriter != null) {
            state.acceptPending = false;
            logger.debug("Sending deferred accept for call {}", callIdUnsigned(state.callId));
            var acceptMsg = mapper.createObjectNode();
            acceptMsg.put("type", "accept");
            state.controlWriter.println(writeJson(acceptMsg));
        }
    }

    private SendMessageResult sendOfferViaSignal(CallState state, byte[] opaque) {
        var offerMessage = new OfferMessage(state.callId, OfferMessage.Type.AUDIO_CALL, opaque);
        var callMessage = SignalServiceCallMessage.forOffer(offerMessage, state.deviceId);
        final var result = context.getSendHelper().sendCallMessage(callMessage, state.recipientId);
        logger.debug("Sent offer via Signal for call {}", callIdUnsigned(state.callId));
        return result;
    }

    private SendMessageResult sendAnswerViaSignal(CallState state, byte[] opaque) {
        var answerMessage = new AnswerMessage(state.callId, opaque);
        var callMessage = SignalServiceCallMessage.forAnswer(answerMessage, state.deviceId);
        final var result = context.getSendHelper().sendCallMessage(callMessage, state.recipientId);
        logger.debug("Sent answer via Signal for call {}", callIdUnsigned(state.callId));
        return result;
    }

    private SendMessageResult sendIceViaSignal(CallState state, List<byte[]> opaqueList) {
        var iceUpdates = opaqueList.stream().map(opaque -> new IceUpdateMessage(state.callId, opaque)).toList();
        var callMessage = SignalServiceCallMessage.forIceUpdates(iceUpdates, state.deviceId);
        final var result = context.getSendHelper().sendCallMessage(callMessage, state.recipientId);
        logger.debug("Sent {} ICE candidates via Signal for call {}", opaqueList.size(), callIdUnsigned(state.callId));
        return result;
    }

    private SendMessageResult sendBusyViaSignal(CallState state) {
        var busyMessage = new BusyMessage(state.callId);
        var callMessage = SignalServiceCallMessage.forBusy(busyMessage, state.deviceId);
        return context.getSendHelper().sendCallMessage(callMessage, state.recipientId);
    }

    private SendMessageResult sendHangupViaSignal(CallState state, String hangupType) {
        var type = switch (hangupType) {
            case "accepted", "acceptedonanotherdevice" -> HangupMessage.Type.ACCEPTED;
            case "declined", "declinedonanotherdevice" -> HangupMessage.Type.DECLINED;
            case "busy", "busyonanotherdevice" -> HangupMessage.Type.BUSY;
            default -> HangupMessage.Type.NORMAL;
        };
        var hangupMessage = new HangupMessage(state.callId, type, 0);
        var callMessage = SignalServiceCallMessage.forHangup(hangupMessage, state.deviceId);
        final var result = context.getSendHelper().sendCallMessage(callMessage, state.recipientId);
        logger.debug("Sent hangup ({}) via Signal for call {}", hangupType, callIdUnsigned(state.callId));
        return result;
    }

    private byte[] getRemoteIdentityKey(CallState state) {
        try {
            var address = context.getRecipientHelper().resolveSignalServiceAddress(state.recipientId);
            var serviceId = address.getServiceId();
            var identityInfo = account.getIdentityKeyStore().getIdentityInfo(serviceId);
            if (identityInfo != null) {
                return getRawIdentityKeyBytes(identityInfo.getIdentityKey());
            }
        } catch (Exception e) {
            logger.warn("Failed to get remote identity key for call {}", callIdUnsigned(state.callId), e);
        }
        logger.warn("Using local identity key as fallback for remote identity key");
        return getRawIdentityKeyBytes(account.getAciIdentityKeyPair().getPublicKey());
    }

    /**
     * Strip the 0x05 DJB type prefix from a serialized identity key to get the
     * raw 32-byte Curve25519 public key. Signal Android does this via
     * WebRtcUtil.getPublicKeyBytes() before passing keys to RingRTC.
     */
    private static byte[] getRawIdentityKeyBytes(IdentityKey identityKey) {
        var serializedKey = identityKey.serialize();
        return getRawIdentityKeyBytes(serializedKey);
    }

    private static byte[] getRawIdentityKeyBytes(final byte[] serializedKey) {
        if (serializedKey.length == 33 && serializedKey[0] == 0x05) {
            return java.util.Arrays.copyOfRange(serializedKey, 1, serializedKey.length);
        }
        return serializedKey;
    }

    private static String writeJson(ObjectNode node) {
        try {
            return mapper.writeValueAsString(node);
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            throw new RuntimeException("Failed to serialize JSON", e);
        }
    }

    private void endCall(final long callId, final String reason) {
        var state = activeCalls.remove(callId);
        dependencies.getAuthenticatedSignalWebSocket().removeKeepAliveToken("call" + callId);
        dependencies.getUnauthenticatedSignalWebSocket().removeKeepAliveToken("call" + callId);
        if (state == null) return;

        state.state = CallInfo.State.ENDED;
        fireCallEvent(state, reason);
        logger.debug("Call {} ended: {}", callIdUnsigned(callId), reason);

        // Send Signal protocol hangup to remote peer (unless they initiated the end)
        if (state.groupId == null
                && !"remote_hangup".equals(reason)
                && !"rejected".equals(reason)
                && !"remote_busy".equals(reason)
                && !"ringrtc_hangup".equals(reason)) {
            var hangupMessage = new HangupMessage(callId, HangupMessage.Type.NORMAL, 0);
            var callMessage = SignalServiceCallMessage.forHangup(hangupMessage, null);
            final var result = context.getSendHelper().sendCallMessage(callMessage, state.recipientId);
            if (!result.isSuccess()) {
                logger.warn("Failed to send hangup to remote for call {}", callIdUnsigned(callId));
                logSendMessageResult(result);
            }
        }

        // Send hangup via control channel (stdin) before killing process
        if (state.controlWriter != null) {
            try {
                var hangupMsg = mapper.createObjectNode();
                hangupMsg.put("type", "hangup");
                state.controlWriter.println(writeJson(hangupMsg));
                state.controlWriter.close();
            } catch (Exception e) {
                logger.debug("Failed to send hangup via control channel", e);
            }
        }

        // Kill tunnel process. In a group call it first leaves the call on the SFU (on the
        // hangup above), or members keep seeing us in it: give it a moment.
        if (state.tunnelProcess != null && state.tunnelProcess.isAlive()) {
            if (state.groupId != null) {
                try {
                    state.tunnelProcess.waitFor(2, TimeUnit.SECONDS);
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                }
            }
            if (state.tunnelProcess.isAlive()) {
                state.tunnelProcess.destroy();
            }
        }
    }

    private void handleRingTimeout(final long callId) {
        var state = activeCalls.get(callId);
        if (state == null) return;

        if (state.state == CallInfo.State.RINGING_INCOMING || state.state == CallInfo.State.RINGING_OUTGOING) {
            logger.debug("Call {} ring timeout", callIdUnsigned(callId));
            endCall(callId, "ring_timeout");
        }
    }

    private static long generateCallId() {
        return new BigInteger(64, new SecureRandom()).longValue();
    }

    @Override
    public void close() {
        scheduler.shutdownNow();
        for (var callId : new ArrayList<>(activeCalls.keySet())) {
            endCall(callId, "shutdown");
        }
        synchronized (callEventListeners) {
            callEventListeners.clear();
        }
    }

    // --- Internal call state tracking ---

    static class CallState {

        final long callId;
        volatile CallInfo.State state;
        final RecipientId recipientId;
        volatile Integer deviceId;
        final boolean isOutgoing;
        volatile String inputDeviceName;
        volatile String outputDeviceName;
        volatile Process tunnelProcess;
        volatile PrintWriter controlWriter;
        // Control messages queued before the tunnel process starts
        final List<String> pendingControlMessages = Collections.synchronizedList(new ArrayList<>());
        // Accept deferred until tunnel reports Ringing state
        volatile boolean acceptPending = false;
        // True once the tunnel has reported "Ringing" (ready to accept)
        volatile boolean tunnelRinging = false;
        // A group call (on the SFU) instead of a 1:1 call
        volatile GroupIdV2 groupId;
        // Ring the group's members once joined (a call we start)
        volatile boolean ringOnJoin = false;
        // The era last announced in the group
        volatile String announcedEra;
        volatile boolean isVideo = false;

        CallState(
                long callId,
                CallInfo.State state,
                RecipientId recipientId,
                final Integer deviceId,
                boolean isOutgoing
        ) {
            this.callId = callId;
            this.state = state;
            this.recipientId = recipientId;
            this.deviceId = deviceId;
            this.isOutgoing = isOutgoing;
        }

        CallInfo toCallInfo(RecipientAddressResolver addressResolver) {
            return new CallInfo(callId,
                    state,
                    addressResolver.resolveRecipientAddress(recipientId).toApiRecipientAddress(),
                    inputDeviceName,
                    outputDeviceName,
                    isOutgoing,
                    groupId == null ? null : groupId.toBase64(),
                    isVideo);
        }
    }
}
