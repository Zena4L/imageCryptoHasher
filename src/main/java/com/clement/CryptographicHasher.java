package com.clement;

import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;

/**
 * Thread-safe implementation using java.security.MessageDigest.
 * No external dependencies required.
 */
public class CryptographicHasher implements ContentHasher {

    private static final int STREAM_BUFFER_SIZE = 8192;
    private final HashAlgorithm defaultAlgorithm;

    public CryptographicHasher() {
        this(HashAlgorithm.SHA_256);
    }

    public CryptographicHasher(HashAlgorithm defaultAlgorithm) {
        if (defaultAlgorithm == null) {
            throw new IllegalArgumentException("defaultAlgorithm must not be null");
        }
        this.defaultAlgorithm = defaultAlgorithm;
    }

    @Override
    public HashResult hash(byte[] content) {
        return hash(content, defaultAlgorithm);
    }

    @Override
    public HashResult hash(byte[] content, HashAlgorithm algorithm) {
        if (content == null) {
            throw new IllegalArgumentException("content must not be null");
        }
        if (algorithm == null) {
            throw new IllegalArgumentException("algorithm must not be null");
        }
        long start = System.nanoTime();
        MessageDigest digest = getDigest(algorithm);
        byte[] hashBytes = digest.digest(content);
        Duration elapsed = Duration.ofNanos(System.nanoTime() - start);
        return new HashResult(
            HexFormat.of().formatHex(hashBytes),
            algorithm,
            content.length,
            elapsed
        );
    }

    @Override
    public HashResult hash(InputStream content) throws IOException {
        return hash(content, defaultAlgorithm);
    }

    @Override
    public HashResult hash(InputStream content, HashAlgorithm algorithm) throws IOException {
        if (content == null) {
            throw new IllegalArgumentException("content must not be null");
        }
        if (algorithm == null) {
            throw new IllegalArgumentException("algorithm must not be null");
        }
        long start = System.nanoTime();
        MessageDigest digest = getDigest(algorithm);
        byte[] buffer = new byte[STREAM_BUFFER_SIZE];
        long totalBytes = 0;
        int bytesRead;
        while ((bytesRead = content.read(buffer)) != -1) {
            digest.update(buffer, 0, bytesRead);
            totalBytes += bytesRead;
        }
        Duration elapsed = Duration.ofNanos(System.nanoTime() - start);
        return new HashResult(
            HexFormat.of().formatHex(digest.digest()),
            algorithm,
            totalBytes,
            elapsed
        );
    }

    private MessageDigest getDigest(HashAlgorithm algorithm) {
        try {
            return MessageDigest.getInstance(algorithm.getAlgorithmName());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("Algorithm not available: " + algorithm.getAlgorithmName(), e);
        }
    }
}