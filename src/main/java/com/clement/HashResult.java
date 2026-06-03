package com.clement;

import java.time.Duration;

/**
 * Immutable result of a hash computation.
 */
public record HashResult(
        String hexHash,
        HashAlgorithm algorithm,
        long bytesProcessed,
        Duration computationTime
) {
    public HashResult {
        if (hexHash == null || hexHash.isBlank()) {
            throw new IllegalArgumentException("hexHash must not be null or blank");
        }
        if (algorithm == null) {
            throw new IllegalArgumentException("algorithm must not be null");
        }
        if (bytesProcessed < 0) {
            throw new IllegalArgumentException("bytesProcessed must not be negative");
        }
    }
}