package org.asamk.signal.manager.storage;

import org.asamk.signal.manager.util.IOUtils;
import org.asamk.signal.manager.util.MimeUtils;
import org.asamk.signal.manager.util.Utils;
import org.whispersystems.signalservice.api.messages.SignalServiceAttachmentPointer;
import org.whispersystems.signalservice.api.messages.SignalServiceAttachmentRemoteId;
import org.whispersystems.signalservice.api.util.StreamDetails;

import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.Optional;

public class AttachmentStore {

    private final File attachmentsPath;

    public AttachmentStore(final File attachmentsPath) {
        this.attachmentsPath = attachmentsPath;
        wipeLeftovers();
    }

    /**
     * Files from before this process can't be read anymore (their key is gone with it), and
     * files from before encryption were in the clear: overwrite and delete them all.
     */
    private void wipeLeftovers() {
        var files = attachmentsPath.listFiles(File::isFile);
        if (files == null) {
            return;
        }
        for (var file : files) {
            try (var out = new java.io.RandomAccessFile(file, "rw")) {
                var zeros = new byte[64 * 1024];
                for (long left = out.length(); left > 0; left -= zeros.length) {
                    out.write(zeros, 0, (int) Math.min(left, zeros.length));
                }
                out.getFD().sync();
            } catch (IOException ignored) {
            }
            //noinspection ResultOfMethodCallIgnored
            file.delete();
        }
    }

    public void storeAttachmentPreview(
            final SignalServiceAttachmentPointer pointer,
            final AttachmentStorer storer
    ) throws IOException {
        storeAttachment(getAttachmentPreviewFile(pointer.getRemoteId(),
                pointer.getFileName(),
                Optional.ofNullable(pointer.getContentType())), storer);
    }

    public void storeAttachment(
            final SignalServiceAttachmentPointer pointer,
            final AttachmentStorer storer
    ) throws IOException {
        storeAttachment(getAttachmentFile(pointer), storer);
    }

    public File getAttachmentFile(final SignalServiceAttachmentPointer pointer) {
        return getAttachmentFile(pointer.getRemoteId(),
                pointer.getFileName(),
                Optional.ofNullable(pointer.getContentType()));
    }

    public StreamDetails retrieveAttachment(final String id) throws IOException {
        final var safeId = sanitizeId(id);
        final var attachmentFile = new File(attachmentsPath, safeId);
        final var stream = new java.io.BufferedInputStream(EphemeralCipher.decrypting(new java.io.FileInputStream(
                attachmentFile)));
        final var size = EphemeralCipher.plaintextLength(attachmentFile.length());
        // The name's extension, else the content (the file itself is ciphertext)
        var mime = java.nio.file.Files.probeContentType(java.nio.file.Path.of(safeId));
        if (mime == null) {
            mime = org.asamk.signal.manager.util.MimeUtils.getStreamMimeType(stream)
                    .orElse(org.asamk.signal.manager.util.MimeUtils.OCTET_STREAM);
        }
        return new StreamDetails(stream, mime, size);
    }

    private void storeAttachment(final File attachmentFile, final AttachmentStorer storer) throws IOException {
        createAttachmentsDir();
        final var temporaryFile = Files.createTempFile(attachmentsPath.toPath(),
                attachmentFile.getName() + ".",
                ".tmp");
        try {
            // Encrypted as it streams in: no plaintext ever reaches the disk
            try (OutputStream output = EphemeralCipher.encrypting(Files.newOutputStream(temporaryFile))) {
                storer.store(output);
            }
            try {
                Files.move(temporaryFile,
                        attachmentFile.toPath(),
                        StandardCopyOption.ATOMIC_MOVE,
                        StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(temporaryFile, attachmentFile.toPath(), StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(temporaryFile);
        }
    }

    private File getAttachmentPreviewFile(
            SignalServiceAttachmentRemoteId attachmentId,
            Optional<String> filename,
            Optional<String> contentType
    ) {
        final var extension = getAttachmentExtension(filename, contentType);
        final var safe = sanitizeId(attachmentId.toString());
        return new File(attachmentsPath, safe + extension + ".preview");
    }

    private File getAttachmentFile(
            SignalServiceAttachmentRemoteId attachmentId,
            Optional<String> filename,
            Optional<String> contentType
    ) {
        final var extension = getAttachmentExtension(filename, contentType);
        final var safe = sanitizeId(attachmentId.toString());
        return new File(attachmentsPath, safe + extension);
    }

    private static String sanitizeId(final String id) {
        if (id == null) {
            return "";
        }
        return id.replaceAll("[^A-Za-z0-9_.-]", "_");
    }

    private static String getAttachmentExtension(final Optional<String> filename, final Optional<String> contentType) {
        return filename.filter(f -> f.contains("."))
                .map(f -> f.substring(f.lastIndexOf(".") + 1))
                .or(() -> contentType.flatMap(MimeUtils::guessExtensionFromMimeType))
                .map(ext -> "." + ext)
                .orElse("");
    }

    private void createAttachmentsDir() throws IOException {
        IOUtils.createPrivateDirectories(attachmentsPath);
    }

    @FunctionalInterface
    public interface AttachmentStorer {

        void store(OutputStream outputStream) throws IOException;
    }
}
