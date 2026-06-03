package com.clement;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.*;

class HashResultTest {

    // ─── Valid Construction ───────────────────────────────────────────────────

    @Nested
    @DisplayName("Valid Construction")
    class ValidConstructionTests {

        @Test
        @DisplayName("creates record with valid parameters")
        void validConstruction() {
            HashResult result = new HashResult("abcdef1234567890", HashAlgorithm.SHA_256, 100, Duration.ofMillis(5));
            assertEquals("abcdef1234567890", result.hexHash());
            assertEquals(HashAlgorithm.SHA_256, result.algorithm());
            assertEquals(100, result.bytesProcessed());
            assertEquals(Duration.ofMillis(5), result.computationTime());
        }

        @Test
        @DisplayName("zero bytesProcessed is valid")
        void zeroBytesProcessed() {
            HashResult result = new HashResult("abc123", HashAlgorithm.MD5, 0, Duration.ZERO);
            assertEquals(0, result.bytesProcessed());
        }

        @Test
        @DisplayName("zero duration is valid")
        void zeroDuration() {
            HashResult result = new HashResult("abc123", HashAlgorithm.SHA_512, 10, Duration.ZERO);
            assertEquals(Duration.ZERO, result.computationTime());
        }

        @Test
        @DisplayName("all algorithm values are accepted")
        void allAlgorithmsValid() {
            for (HashAlgorithm algo : HashAlgorithm.values()) {
                HashResult result = new HashResult("hash", algo, 1, Duration.ofNanos(1));
                assertEquals(algo, result.algorithm());
            }
        }

        @Test
        @DisplayName("large bytesProcessed is valid")
        void largeBytesProcessed() {
            HashResult result = new HashResult("hash", HashAlgorithm.SHA_256, Long.MAX_VALUE, Duration.ofSeconds(1));
            assertEquals(Long.MAX_VALUE, result.bytesProcessed());
        }
    }

    // ─── Validation: hexHash ─────────────────────────────────────────────────

    @Nested
    @DisplayName("hexHash Validation")
    class HexHashValidationTests {

        @Test
        @DisplayName("null hexHash throws IllegalArgumentException")
        void nullHexHash() {
            IllegalArgumentException ex = assertThrows(
                    IllegalArgumentException.class,
                    () -> new HashResult(null, HashAlgorithm.SHA_256, 0, Duration.ZERO)
            );
            assertEquals("hexHash must not be null or blank", ex.getMessage());
        }

        @Test
        @DisplayName("empty hexHash throws IllegalArgumentException")
        void emptyHexHash() {
            IllegalArgumentException ex = assertThrows(
                    IllegalArgumentException.class,
                    () -> new HashResult("", HashAlgorithm.SHA_256, 0, Duration.ZERO)
            );
            assertEquals("hexHash must not be null or blank", ex.getMessage());
        }

        @Test
        @DisplayName("blank hexHash throws IllegalArgumentException")
        void blankHexHash() {
            IllegalArgumentException ex = assertThrows(
                    IllegalArgumentException.class,
                    () -> new HashResult("   ", HashAlgorithm.SHA_256, 0, Duration.ZERO)
            );
            assertEquals("hexHash must not be null or blank", ex.getMessage());
        }
    }

    // ─── Validation: algorithm ───────────────────────────────────────────────

    @Nested
    @DisplayName("algorithm Validation")
    class AlgorithmValidationTests {

        @Test
        @DisplayName("null algorithm throws IllegalArgumentException")
        void nullAlgorithm() {
            IllegalArgumentException ex = assertThrows(
                    IllegalArgumentException.class,
                    () -> new HashResult("abc123", null, 0, Duration.ZERO)
            );
            assertEquals("algorithm must not be null", ex.getMessage());
        }
    }

    // ─── Validation: bytesProcessed ──────────────────────────────────────────

    @Nested
    @DisplayName("bytesProcessed Validation")
    class BytesProcessedValidationTests {

        @Test
        @DisplayName("negative bytesProcessed throws IllegalArgumentException")
        void negativeBytesProcessed() {
            IllegalArgumentException ex = assertThrows(
                    IllegalArgumentException.class,
                    () -> new HashResult("abc123", HashAlgorithm.SHA_256, -1, Duration.ZERO)
            );
            assertEquals("bytesProcessed must not be negative", ex.getMessage());
        }

        @Test
        @DisplayName("most negative bytesProcessed throws IllegalArgumentException")
        void mostNegativeBytesProcessed() {
            assertThrows(
                    IllegalArgumentException.class,
                    () -> new HashResult("abc123", HashAlgorithm.SHA_256, Long.MIN_VALUE, Duration.ZERO)
            );
        }
    }

    // ─── Record Equality & toString ──────────────────────────────────────────

    @Nested
    @DisplayName("Record Behavior")
    class RecordBehaviorTests {

        @Test
        @DisplayName("equals works for identical values")
        void equalsIdentical() {
            Duration d = Duration.ofMillis(1);
            HashResult r1 = new HashResult("abc", HashAlgorithm.SHA_256, 10, d);
            HashResult r2 = new HashResult("abc", HashAlgorithm.SHA_256, 10, d);
            assertEquals(r1, r2);
        }

        @Test
        @DisplayName("not equal for different hexHash")
        void notEqualDifferentHash() {
            Duration d = Duration.ofMillis(1);
            HashResult r1 = new HashResult("abc", HashAlgorithm.SHA_256, 10, d);
            HashResult r2 = new HashResult("def", HashAlgorithm.SHA_256, 10, d);
            assertNotEquals(r1, r2);
        }

        @Test
        @DisplayName("not equal for different algorithm")
        void notEqualDifferentAlgorithm() {
            Duration d = Duration.ofMillis(1);
            HashResult r1 = new HashResult("abc", HashAlgorithm.SHA_256, 10, d);
            HashResult r2 = new HashResult("abc", HashAlgorithm.SHA_512, 10, d);
            assertNotEquals(r1, r2);
        }

        @Test
        @DisplayName("not equal for different bytesProcessed")
        void notEqualDifferentBytes() {
            Duration d = Duration.ofMillis(1);
            HashResult r1 = new HashResult("abc", HashAlgorithm.SHA_256, 10, d);
            HashResult r2 = new HashResult("abc", HashAlgorithm.SHA_256, 20, d);
            assertNotEquals(r1, r2);
        }

        @Test
        @DisplayName("hashCode consistent with equals")
        void hashCodeConsistent() {
            Duration d = Duration.ofMillis(1);
            HashResult r1 = new HashResult("abc", HashAlgorithm.SHA_256, 10, d);
            HashResult r2 = new HashResult("abc", HashAlgorithm.SHA_256, 10, d);
            assertEquals(r1.hashCode(), r2.hashCode());
        }

        @Test
        @DisplayName("toString contains field values")
        void toStringContainsFields() {
            HashResult result = new HashResult("abc123", HashAlgorithm.SHA_256, 42, Duration.ofMillis(7));
            String str = result.toString();
            assertTrue(str.contains("abc123"));
            assertTrue(str.contains("SHA_256"));
            assertTrue(str.contains("42"));
        }
    }
}
