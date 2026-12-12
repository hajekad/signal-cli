package org.asamk.signal.manager.storage;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Files encrypted with a key that exists only in this process's memory: received
 * attachments never reach the disk in the clear, and after a restart old files can't be read
 * by anyone (they are deleted on start).
 *
 * <p>Format: {@code "SCE1"}, an 8-byte random nonce prefix, then chunks of up to
 * {@link #CHUNK} plaintext bytes, each as a 4-byte big-endian length and its AES-256-GCM
 * ciphertext (with tag). The nonce is the prefix and the chunk's 4-byte counter; the
 * additional data marks the last chunk, so a cut-off file doesn't read as complete.
 */
public final class EphemeralCipher {

    static final int CHUNK = 64 * 1024;
    private static final byte[] MAGIC = "SCE1".getBytes(StandardCharsets.US_ASCII);
    private static final int TAG_BITS = 128;
    private static final int HEADER = MAGIC.length + 8;
    private static final int OVERHEAD = 4 + TAG_BITS / 8;

    private static final SecretKey KEY = newKey();
    private static final SecureRandom RANDOM = new SecureRandom();

    private EphemeralCipher() {
    }

    private static SecretKey newKey() {
        try {
            var generator = KeyGenerator.getInstance("AES");
            generator.init(256, new SecureRandom());
            return generator.generateKey();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES-256 unavailable", e);
        }
    }

    /** Plaintext size of an encrypted file of {@code fileLength} bytes. */
    public static long plaintextLength(final long fileLength) {
        var body = fileLength - HEADER;
        if (body <= 0) {
            return 0;
        }
        var chunks = body / (CHUNK + OVERHEAD) + (body % (CHUNK + OVERHEAD) > 0 ? 1 : 0);
        return Math.max(0, body - chunks * OVERHEAD);
    }

    private static byte[] nonce(final byte[] prefix, final int counter) {
        return ByteBuffer.allocate(12).put(prefix).putInt(counter).array();
    }

    private static byte[] seal(final byte[] prefix, final int counter, final boolean last, final byte[] data, final int len) throws IOException {
        try {
            var cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, KEY, new GCMParameterSpec(TAG_BITS, nonce(prefix, counter)));
            cipher.updateAAD(new byte[]{(byte) (last ? 1 : 0)});
            return cipher.doFinal(data, 0, len);
        } catch (GeneralSecurityException e) {
            throw new IOException("encrypting failed", e);
        }
    }

    private static byte[] open(final byte[] prefix, final int counter, final boolean last, final byte[] sealed) throws IOException {
        try {
            var cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, KEY, new GCMParameterSpec(TAG_BITS, nonce(prefix, counter)));
            cipher.updateAAD(new byte[]{(byte) (last ? 1 : 0)});
            return cipher.doFinal(sealed);
        } catch (GeneralSecurityException e) {
            throw new IOException("not readable (from before a restart, or damaged)", e);
        }
    }

    /** Encrypts everything written to it into {@code out}, chunk by chunk. */
    public static OutputStream encrypting(final OutputStream out) throws IOException {
        var prefix = new byte[8];
        RANDOM.nextBytes(prefix);
        out.write(MAGIC);
        out.write(prefix);
        return new FilterOutputStream(out) {
            private final byte[] buffer = new byte[CHUNK];
            private int filled = 0;
            private int counter = 0;
            private boolean closed = false;

            private void emit(final boolean last) throws IOException {
                var sealed = seal(prefix, counter++, last, buffer, filled);
                out.write(ByteBuffer.allocate(4).putInt(sealed.length).array());
                out.write(sealed);
                Arrays.fill(buffer, (byte) 0);
                filled = 0;
            }

            @Override
            public void write(final int b) throws IOException {
                write(new byte[]{(byte) b}, 0, 1);
            }

            @Override
            public void write(final byte[] b, int off, int len) throws IOException {
                while (len > 0) {
                    if (filled == CHUNK) {
                        // More is coming, so this one isn't the last
                        emit(false);
                    }
                    var n = Math.min(len, CHUNK - filled);
                    System.arraycopy(b, off, buffer, filled, n);
                    filled += n;
                    off += n;
                    len -= n;
                }
            }

            @Override
            public void flush() {
                // Chunks go out whole; the last one on close
            }

            @Override
            public void close() throws IOException {
                if (closed) {
                    return;
                }
                closed = true;
                emit(true);
                out.close();
            }
        };
    }

    /** Decrypts a stream written by {@link #encrypting}; fails on a damaged or cut-off one. */
    public static InputStream decrypting(final InputStream in) throws IOException {
        var data = new DataInputStream(in);
        var magic = new byte[MAGIC.length];
        var prefix = new byte[8];
        try {
            data.readFully(magic);
            data.readFully(prefix);
        } catch (EOFException e) {
            throw new IOException("not an encrypted attachment");
        }
        if (!Arrays.equals(magic, MAGIC)) {
            throw new IOException("not an encrypted attachment");
        }
        return new InputStream() {
            private byte[] chunk = new byte[0];
            private int pos = 0;
            private int counter = 0;
            private boolean done = false;
            private byte[] pending = readSealed();

            private byte[] readSealed() throws IOException {
                int len;
                try {
                    len = data.readInt();
                } catch (EOFException e) {
                    return null;
                }
                if (len < TAG_BITS / 8 || len > CHUNK + TAG_BITS / 8) {
                    throw new IOException("damaged attachment");
                }
                var sealed = new byte[len];
                data.readFully(sealed);
                return sealed;
            }

            private boolean fill() throws IOException {
                while (pos >= chunk.length) {
                    if (done) {
                        return false;
                    }
                    if (pending == null) {
                        throw new IOException("cut-off attachment");
                    }
                    var next = readSealed();
                    var last = next == null;
                    chunk = open(prefix, counter++, last, pending);
                    pos = 0;
                    pending = next;
                    done = last;
                }
                return true;
            }

            @Override
            public int read() throws IOException {
                return fill() ? chunk[pos++] & 0xff : -1;
            }

            @Override
            public int read(final byte[] b, final int off, final int len) throws IOException {
                if (len == 0) {
                    return 0;
                }
                if (!fill()) {
                    return -1;
                }
                var n = Math.min(len, chunk.length - pos);
                System.arraycopy(chunk, pos, b, off, n);
                pos += n;
                return n;
            }

            @Override
            public void close() throws IOException {
                Arrays.fill(chunk, (byte) 0);
                data.close();
            }
        };
    }

    /** For tests: round-trips bytes through a stream pair. */
    static byte[] roundTrip(final byte[] plain) throws IOException {
        var sink = new ByteArrayOutputStream();
        try (var out = encrypting(sink)) {
            out.write(plain);
        }
        try (var in = decrypting(new java.io.ByteArrayInputStream(sink.toByteArray()))) {
            return in.readAllBytes();
        }
    }
}
