package org.asamk.signal.commands;

import net.sourceforge.argparse4j.inf.Namespace;
import net.sourceforge.argparse4j.inf.Subparser;

import org.asamk.signal.commands.exceptions.CommandException;
import org.asamk.signal.commands.exceptions.IOErrorException;
import org.asamk.signal.manager.Manager;
import org.asamk.signal.output.JsonWriter;
import org.asamk.signal.output.OutputWriter;
import org.asamk.signal.output.PlainTextWriter;
import org.asamk.signal.util.CommandUtil;

import java.io.IOException;

public class StartGroupCallCommand implements JsonRpcLocalCommand {

    @Override
    public String getName() {
        return "startGroupCall";
    }

    @Override
    public void attachToSubparser(final Subparser subparser) {
        subparser.help("Start a call in a group and ring its members.");
        subparser.addArgument("-g", "--group-id", "--group").required(true).help("Specify the group ID.");
    }

    @Override
    public void handleCommand(
            final Namespace ns,
            final Manager m,
            final OutputWriter outputWriter
    ) throws CommandException {
        final var groupId = CommandUtil.getGroupId(ns.getString("group-id"));
        try {
            var callInfo = m.startGroupCall(groupId);
            switch (outputWriter) {
                case PlainTextWriter writer -> {
                    writer.println("Group call started:");
                    writer.println("  Call ID: {}", callInfo.callId());
                    writer.println("  State: {}", callInfo.state());
                }
                case JsonWriter writer -> writer.write(new JsonCallInfo(callInfo.callId(),
                        callInfo.state().name(),
                        callInfo.inputDeviceName(),
                        callInfo.outputDeviceName()));
            }
        } catch (IOException e) {
            throw new IOErrorException("Failed to start the group call: " + e.getMessage(), e);
        }
    }

    private record JsonCallInfo(long callId, String state, String inputDeviceName, String outputDeviceName) {}
}
