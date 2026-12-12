package org.asamk.signal.manager.api;

public record CallInfo(
        long callId,
        State state,
        RecipientAddress recipient,
        String inputDeviceName,
        String outputDeviceName,
        boolean isOutgoing,
        String groupId,
        boolean isVideo
) {

    public CallInfo(
            long callId,
            State state,
            RecipientAddress recipient,
            String inputDeviceName,
            String outputDeviceName,
            boolean isOutgoing
    ) {
        this(callId, state, recipient, inputDeviceName, outputDeviceName, isOutgoing, null, false);
    }

    public enum State {
        IDLE,
        RINGING_INCOMING,
        RINGING_OUTGOING,
        CONNECTING,
        CONNECTED,
        RECONNECTING,
        ENDED
    }
}
