package com.clement;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.*;

class CryptographicHasherTest {

    private CryptographicHasher hasher;

    @BeforeEach
    void setUp() {
        hasher = new CryptographicHasher();
    }

    // ─── Constructor Tests ───────────────────────────────────────────────────

    @Nested
    @DisplayName("Constructor")
    class ConstructorTests {

        @Test
        @DisplayName("default constructor sets SHA-256 as default algorithm")
        void defaultConstructorUsesSha256() {
            CryptographicHasher defaultHasher = new CryptographicHasher();
            byte[] content = "test".getBytes(StandardCharsets.UTF_8);
            HashResult result = defaultHasher.hash(content);
            assertEquals(HashAlgorithm.SHA_256, result.algorithm());
        }

        @Test
        @DisplayName("parameterized constructor sets specified algorithm")
        void parameterizedConstructorSetsAlgorithm() {
            CryptographicHasher sha512Hasher = new CryptographicHasher(HashAlgorithm.SHA_512);
            byte[] content = "test".getBytes(StandardCharsets.UTF_8);
            HashResult result = sha512Hasher.hash(content);
            assertEquals(HashAlgorithm.SHA_512, result.algorithm());
        }

        @Test
        @DisplayName("null algorithm in constructor throws IllegalArgumentException")
        void nullAlgorithmThrows() {
            IllegalArgumentException ex = assertThrows(
                    IllegalArgumentException.class,
                    () -> new CryptographicHasher(null)
            );
            assertEquals("defaultAlgorithm must not be null", ex.getMessage());
        }
    }

    // ─── hash(byte[]) Tests ──────────────────────────────────────────────────

    @Nested
    @DisplayName("hash(byte[])")
    class HashByteArrayDefaultTests {

        @Test
        @DisplayName("hashes empty byte array correctly")
        void emptyByteArray() {
            // SHA-256 of empty input
            HashResult result = hasher.hash(new byte[0]);
            assertEquals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", result.hexHash());
            assertEquals(HashAlgorithm.SHA_256, result.algorithm());
            assertEquals(0, result.bytesProcessed());
            assertNotNull(result.computationTime());
        }

        @Test
        @DisplayName("hashes 'hello world' correctly with SHA-256")
        void helloWorldSha256() {
            byte[] content = "hello world".getBytes(StandardCharsets.UTF_8);
            HashResult result = hasher.hash(content);
            assertEquals("b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9", result.hexHash());
            assertEquals(11, result.bytesProcessed());
        }

        @Test
        @DisplayName("null byte array throws IllegalArgumentException")
        void nullByteArrayThrows() {
            IllegalArgumentException ex = assertThrows(
                    IllegalArgumentException.class,
                    () -> hasher.hash((byte[]) null)
            );
            assertEquals("content must not be null", ex.getMessage());
        }

        @Test
        @DisplayName("computation time is non-negative")
        void computationTimeNonNegative() {
            HashResult result = hasher.hash("data".getBytes(StandardCharsets.UTF_8));
            assertFalse(result.computationTime().isNegative());
        }

        @Test
        @DisplayName("same input always produces same hash")
        void deterministic() {
            byte[] content = "deterministic test".getBytes(StandardCharsets.UTF_8);
            HashResult r1 = hasher.hash(content);
            HashResult r2 = hasher.hash(content);
            assertEquals(r1.hexHash(), r2.hexHash());
        }

        @Test
        @DisplayName("different input produces different hash")
        void differentInputDifferentHash() {
            HashResult r1 = hasher.hash("input1".getBytes(StandardCharsets.UTF_8));
            HashResult r2 = hasher.hash("input2".getBytes(StandardCharsets.UTF_8));
            assertNotEquals(r1.hexHash(), r2.hexHash());
        }

        @Test
        @DisplayName("single byte input produces valid hash")
        void singleByte() {
            HashResult result = hasher.hash(new byte[]{0x42});
            assertEquals(HashAlgorithm.SHA_256, result.algorithm());
            assertEquals(1, result.bytesProcessed());
            assertEquals(64, result.hexHash().length()); // SHA-256 = 64 hex chars
        }

        @Test
        @DisplayName("large content hashes correctly")
        void largeContent() {
            byte[] large = new byte[1024 * 1024]; // 1MB of zeros
            HashResult result = hasher.hash(large);
            assertEquals(1024 * 1024, result.bytesProcessed());
            assertEquals(64, result.hexHash().length());
        }
    }

    // ─── hash(byte[], HashAlgorithm) Tests ───────────────────────────────────

    @Nested
    @DisplayName("hash(byte[], HashAlgorithm)")
    class HashByteArrayWithAlgorithmTests {

        @Test
        @DisplayName("SHA-256 produces correct hash for known vector")
        void sha256KnownVector() {
            byte[] content = "abc".getBytes(StandardCharsets.UTF_8);
            HashResult result = hasher.hash(content, HashAlgorithm.SHA_256);
            assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", result.hexHash());
            assertEquals(HashAlgorithm.SHA_256, result.algorithm());
            assertEquals(3, result.bytesProcessed());
        }

        @Test
        @DisplayName("SHA-512 produces correct hash for known vector")
        void sha512KnownVector() {
            byte[] content = "abc".getBytes(StandardCharsets.UTF_8);
            HashResult result = hasher.hash(content, HashAlgorithm.SHA_512);
            assertEquals(
                    "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                            + "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
                    result.hexHash()
            );
            assertEquals(HashAlgorithm.SHA_512, result.algorithm());
            assertEquals(3, result.bytesProcessed());
            assertEquals(128, result.hexHash().length()); // SHA-512 = 128 hex chars
        }

        @Test
        @DisplayName("MD5 produces correct hash for known vector")
        void md5KnownVector() {
            byte[] content = "abc".getBytes(StandardCharsets.UTF_8);
            HashResult result = hasher.hash(content, HashAlgorithm.MD5);
            assertEquals("900150983cd24fb0d6963f7d28e17f72", result.hexHash());
            assertEquals(HashAlgorithm.MD5, result.algorithm());
            assertEquals(3, result.bytesProcessed());
            assertEquals(32, result.hexHash().length()); // MD5 = 32 hex chars
        }

        @Test
        @DisplayName("null content throws IllegalArgumentException")
        void nullContentThrows() {
            IllegalArgumentException ex = assertThrows(
                    IllegalArgumentException.class,
                    () -> hasher.hash((byte[]) null, HashAlgorithm.SHA_256)
            );
            assertEquals("content must not be null", ex.getMessage());
        }

        @Test
        @DisplayName("null algorithm throws IllegalArgumentException")
        void nullAlgorithmThrows() {
            IllegalArgumentException ex = assertThrows(
                    IllegalArgumentException.class,
                    () -> hasher.hash("test".getBytes(StandardCharsets.UTF_8), null)
            );
            assertEquals("algorithm must not be null", ex.getMessage());
        }

        @Test
        @DisplayName("overriding algorithm does not change default")
        void overrideDoesNotChangeDefault() {
            HashResult sha512Result = hasher.hash("test".getBytes(StandardCharsets.UTF_8), HashAlgorithm.SHA_512);
            HashResult defaultResult = hasher.hash("test".getBytes(StandardCharsets.UTF_8));
            assertEquals(HashAlgorithm.SHA_512, sha512Result.algorithm());
            assertEquals(HashAlgorithm.SHA_256, defaultResult.algorithm());
        }

        @Test
        @DisplayName("empty byte array with SHA-512")
        void emptyByteArraySha512() {
            HashResult result = hasher.hash(new byte[0], HashAlgorithm.SHA_512);
            assertEquals(
                    "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
                            + "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
                    result.hexHash()
            );
            assertEquals(0, result.bytesProcessed());
        }

        @Test
        @DisplayName("empty byte array with MD5")
        void emptyByteArrayMd5() {
            HashResult result = hasher.hash(new byte[0], HashAlgorithm.MD5);
            assertEquals("d41d8cd98f00b204e9800998ecf8427e", result.hexHash());
        }
    }

    // ─── hash(InputStream) Tests ─────────────────────────────────────────────

    @Nested
    @DisplayName("hash(InputStream)")
    class HashInputStreamDefaultTests {

        @Test
        @DisplayName("hashes empty stream correctly")
        void emptyStream() throws IOException {
            InputStream is = new ByteArrayInputStream(new byte[0]);
            HashResult result = hasher.hash(is);
            assertEquals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", result.hexHash());
            assertEquals(0, result.bytesProcessed());
            assertEquals(HashAlgorithm.SHA_256, result.algorithm());
        }

        @Test
        @DisplayName("hashes 'hello world' stream correctly")
        void helloWorldStream() throws IOException {
            InputStream is = new ByteArrayInputStream("hello world".getBytes(StandardCharsets.UTF_8));
            HashResult result = hasher.hash(is);
            assertEquals("b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9", result.hexHash());
            assertEquals(11, result.bytesProcessed());
        }

        @Test
        @DisplayName("null InputStream throws IllegalArgumentException")
        void nullStreamThrows() {
            IllegalArgumentException ex = assertThrows(
                    IllegalArgumentException.class,
                    () -> hasher.hash((InputStream) null)
            );
            assertEquals("content must not be null", ex.getMessage());
        }

        @Test
        @DisplayName("stream result matches byte array result")
        void streamMatchesByteArray() throws IOException {
            byte[] content = "consistency check across methods".getBytes(StandardCharsets.UTF_8);
            HashResult byteResult = hasher.hash(content);
            HashResult streamResult = hasher.hash(new ByteArrayInputStream(content));
            assertEquals(byteResult.hexHash(), streamResult.hexHash());
            assertEquals(byteResult.bytesProcessed(), streamResult.bytesProcessed());
            assertEquals(byteResult.algorithm(), streamResult.algorithm());
        }

        @Test
        @DisplayName("large stream spanning multiple buffer reads")
        void largeStream() throws IOException {
            // Larger than STREAM_BUFFER_SIZE (8192) to test multi-read
            byte[] large = new byte[8192 * 3 + 100];
            for (int i = 0; i < large.length; i++) {
                large[i] = (byte) (i % 256);
            }
            HashResult streamResult = hasher.hash(new ByteArrayInputStream(large));
            HashResult byteResult = hasher.hash(large);
            assertEquals(byteResult.hexHash(), streamResult.hexHash());
            assertEquals(large.length, streamResult.bytesProcessed());
        }

        @Test
        @DisplayName("stream that throws IOException propagates exception")
        void ioExceptionPropagates() {
            InputStream failingStream = new InputStream() {
                @Override
                public int read() throws IOException {
                    throw new IOException("simulated read failure");
                }
            };
            assertThrows(IOException.class, () -> hasher.hash(failingStream));
        }
    }

    // ─── hash(InputStream, HashAlgorithm) Tests ──────────────────────────────

    @Nested
    @DisplayName("hash(InputStream, HashAlgorithm)")
    class HashInputStreamWithAlgorithmTests {

        @Test
        @DisplayName("SHA-256 stream produces correct hash")
        void sha256Stream() throws IOException {
            byte[] content = "abc".getBytes(StandardCharsets.UTF_8);
            HashResult result = hasher.hash(new ByteArrayInputStream(content), HashAlgorithm.SHA_256);
            assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", result.hexHash());
        }

        @Test
        @DisplayName("SHA-512 stream produces correct hash")
        void sha512Stream() throws IOException {
            byte[] content = "abc".getBytes(StandardCharsets.UTF_8);
            HashResult result = hasher.hash(new ByteArrayInputStream(content), HashAlgorithm.SHA_512);
            assertEquals(
                    "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                            + "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
                    result.hexHash()
            );
            assertEquals(HashAlgorithm.SHA_512, result.algorithm());
        }

        @Test
        @DisplayName("MD5 stream produces correct hash")
        void md5Stream() throws IOException {
            byte[] content = "abc".getBytes(StandardCharsets.UTF_8);
            HashResult result = hasher.hash(new ByteArrayInputStream(content), HashAlgorithm.MD5);
            assertEquals("900150983cd24fb0d6963f7d28e17f72", result.hexHash());
            assertEquals(HashAlgorithm.MD5, result.algorithm());
        }

        @Test
        @DisplayName("null InputStream with algorithm throws IllegalArgumentException")
        void nullStreamWithAlgorithmThrows() {
            IllegalArgumentException ex = assertThrows(
                    IllegalArgumentException.class,
                    () -> hasher.hash((InputStream) null, HashAlgorithm.SHA_256)
            );
            assertEquals("content must not be null", ex.getMessage());
        }

        @Test
        @DisplayName("null algorithm with InputStream throws IllegalArgumentException")
        void nullAlgorithmWithStreamThrows() {
            IllegalArgumentException ex = assertThrows(
                    IllegalArgumentException.class,
                    () -> hasher.hash(new ByteArrayInputStream("test".getBytes(StandardCharsets.UTF_8)), null)
            );
            assertEquals("algorithm must not be null", ex.getMessage());
        }

        @Test
        @DisplayName("stream with algorithm matches byte array with same algorithm")
        void streamMatchesByteArrayWithAlgorithm() throws IOException {
            byte[] content = "cross-method consistency".getBytes(StandardCharsets.UTF_8);
            for (HashAlgorithm algo : HashAlgorithm.values()) {
                HashResult byteResult = hasher.hash(content, algo);
                HashResult streamResult = hasher.hash(new ByteArrayInputStream(content), algo);
                assertEquals(byteResult.hexHash(), streamResult.hexHash(),
                        "Mismatch for algorithm: " + algo);
            }
        }
    }

    // ─── Thread Safety Tests ─────────────────────────────────────────────────

    @Nested
    @DisplayName("Thread Safety")
    class ThreadSafetyTests {

        @Test
        @DisplayName("concurrent hashing produces correct results")
        void concurrentHashing() throws Exception {
            int threadCount = 16;
            ExecutorService executor = Executors.newFixedThreadPool(threadCount);
            CountDownLatch startLatch = new CountDownLatch(1);
            List<Future<HashResult>> futures = new ArrayList<>();

            byte[] content = "concurrent test data".getBytes(StandardCharsets.UTF_8);
            String expectedHash = hasher.hash(content).hexHash();

            for (int i = 0; i < threadCount; i++) {
                futures.add(executor.submit(() -> {
                    startLatch.await();
                    return hasher.hash(content);
                }));
            }

            startLatch.countDown(); // release all threads simultaneously

            List<String> results = new ArrayList<>();
            for (Future<HashResult> future : futures) {
                results.add(future.get().hexHash());
            }

            executor.shutdown();
            assertEquals(Collections.nCopies(threadCount, expectedHash), results);
        }

        @Test
        @DisplayName("concurrent streaming produces correct results")
        void concurrentStreaming() throws Exception {
            int threadCount = 16;
            ExecutorService executor = Executors.newFixedThreadPool(threadCount);
            CountDownLatch startLatch = new CountDownLatch(1);
            List<Future<HashResult>> futures = new ArrayList<>();

            byte[] content = "concurrent stream data".getBytes(StandardCharsets.UTF_8);
            String expectedHash = hasher.hash(content).hexHash();

            for (int i = 0; i < threadCount; i++) {
                futures.add(executor.submit(() -> {
                    startLatch.await();
                    return hasher.hash(new ByteArrayInputStream(content));
                }));
            }

            startLatch.countDown();

            for (Future<HashResult> future : futures) {
                assertEquals(expectedHash, future.get().hexHash());
            }

            executor.shutdown();
        }

        @Test
        @DisplayName("concurrent hashing with different algorithms")
        void concurrentDifferentAlgorithms() throws Exception {
            int threadCount = 12;
            ExecutorService executor = Executors.newFixedThreadPool(threadCount);
            CountDownLatch startLatch = new CountDownLatch(1);
            List<Future<HashResult>> futures = new ArrayList<>();

            byte[] content = "multi-algo concurrent".getBytes(StandardCharsets.UTF_8);
            HashAlgorithm[] algorithms = HashAlgorithm.values();

            for (int i = 0; i < threadCount; i++) {
                HashAlgorithm algo = algorithms[i % algorithms.length];
                futures.add(executor.submit(() -> {
                    startLatch.await();
                    return hasher.hash(content, algo);
                }));
            }

            startLatch.countDown();

            for (int i = 0; i < threadCount; i++) {
                HashAlgorithm expectedAlgo = algorithms[i % algorithms.length];
                HashResult result = futures.get(i).get();
                assertEquals(expectedAlgo, result.algorithm());
                assertEquals(hasher.hash(content, expectedAlgo).hexHash(), result.hexHash());
            }

            executor.shutdown();
        }
    }

    // ─── Default Algorithm Behavior Tests ────────────────────────────────────

    @Nested
    @DisplayName("Default Algorithm Configuration")
    class DefaultAlgorithmTests {

        @Test
        @DisplayName("MD5 default produces MD5 hashes")
        void md5Default() {
            CryptographicHasher md5Hasher = new CryptographicHasher(HashAlgorithm.MD5);
            HashResult result = md5Hasher.hash("test".getBytes(StandardCharsets.UTF_8));
            assertEquals(HashAlgorithm.MD5, result.algorithm());
            assertEquals(32, result.hexHash().length());
        }

        @Test
        @DisplayName("SHA-512 default produces SHA-512 hashes")
        void sha512Default() {
            CryptographicHasher sha512Hasher = new CryptographicHasher(HashAlgorithm.SHA_512);
            HashResult result = sha512Hasher.hash("test".getBytes(StandardCharsets.UTF_8));
            assertEquals(HashAlgorithm.SHA_512, result.algorithm());
            assertEquals(128, result.hexHash().length());
        }

        @Test
        @DisplayName("default algorithm applies to stream variant")
        void defaultAlgorithmAppliesToStream() throws IOException {
            CryptographicHasher sha512Hasher = new CryptographicHasher(HashAlgorithm.SHA_512);
            byte[] content = "stream default test".getBytes(StandardCharsets.UTF_8);
            HashResult result = sha512Hasher.hash(new ByteArrayInputStream(content));
            assertEquals(HashAlgorithm.SHA_512, result.algorithm());
        }
    }
}
