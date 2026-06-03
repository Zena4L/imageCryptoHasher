package com.clement;

import java.io.IOException;
import java.io.InputStream;

/**
 * Strategy interface for computing content hashes.
 * Implementations are thread-safe and stateless.
 */
public interface ContentHasher {

    /**
     * Hash byte array content using the default algorithm.
     */
    HashResult hash(byte[] content);

    /**
     * Hash byte array content using a specific algorithm.
     */
    HashResult hash(byte[] content, HashAlgorithm algorithm);

    /**
     * Hash streamed content using the default algorithm.
     * Suitable for large files that should not be fully buffered in memory.
     */
    HashResult hash(InputStream content) throws IOException;

    /**
     * Hash streamed content using a specific algorithm.
     */
    HashResult hash(InputStream content, HashAlgorithm algorithm) throws IOException;
}