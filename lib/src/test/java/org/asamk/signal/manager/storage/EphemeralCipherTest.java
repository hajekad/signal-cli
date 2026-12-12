package org.asamk.signal.manager.storage;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.Arrays;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

class EphemeralCipherTest {

    private static byte[] sealed(byte[] plain) throws IOException {
        var sink = new ByteArrayOutputStream();
        try (var out = EphemeralCipher.encrypting(sink)) {
            // Odd write sizes cross the chunk boundaries
            for (int i = 0; i < plain.length; i += 7777) {
                out.write(plain, i, Math.min(7777, plain.length - i));
            }
        }
        return sink.toByteArray();
    }

    private static byte[] opened(byte[] file) throws IOException {
        try (var in = EphemeralCipher.decrypting(new ByteArrayInputStream(file))) {
            return in.readAllBytes();
        }
    }

    @Test
    void roundTripsAnySize() throws IOException {
        var random = new Random(1);
        for (int size : new int[]{0, 1, EphemeralCipher.CHUNK - 1, EphemeralCipher.CHUNK, EphemeralCipher.CHUNK + 1, 3 * EphemeralCipher.CHUNK + 5}) {
            var plain = new byte[size];
            random.nextBytes(plain);
            var file = sealed(plain);
            assertArrayEquals(plain, opened(file), "size " + size);
            assertEquals(size, EphemeralCipher.plaintextLength(file.length), "length of " + size);
        }
    }

    @Test
    void ciphertextHidesThePlaintext() throws IOException {
        var plain = "the secret group photo".repeat(100).getBytes();
        var file = sealed(plain);
        assertFalse(new String(file, java.nio.charset.StandardCharsets.ISO_8859_1).contains("secret"));
    }

    @Test
    void rejectsTamperingAndTruncation() throws IOException {
        var plain = new byte[2 * EphemeralCipher.CHUNK + 10];
        var file = sealed(plain);
        var flipped = file.clone();
        flipped[flipped.length / 2] ^= 1;
        assertThrows(IOException.class, () -> opened(flipped));
        // Dropping the last chunk must not read as a complete file
        var cut = Arrays.copyOf(file, 12 + 2 * (4 + EphemeralCipher.CHUNK + 16));
        assertThrows(IOException.class, () -> opened(cut));
        assertThrows(IOException.class, () -> opened("plain old jpeg".getBytes()));
    }
}
