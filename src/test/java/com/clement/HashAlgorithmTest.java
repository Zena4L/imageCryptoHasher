package com.clement;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class HashAlgorithmTest {

    @Test
    @DisplayName("SHA_256 maps to correct MessageDigest name")
    void sha256AlgorithmName() {
        assertEquals("SHA-256", HashAlgorithm.SHA_256.getAlgorithmName());
    }

    @Test
    @DisplayName("SHA_512 maps to correct MessageDigest name")
    void sha512AlgorithmName() {
        assertEquals("SHA-512", HashAlgorithm.SHA_512.getAlgorithmName());
    }

    @Test
    @DisplayName("MD5 maps to correct MessageDigest name")
    void md5AlgorithmName() {
        assertEquals("MD5", HashAlgorithm.MD5.getAlgorithmName());
    }

    @Test
    @DisplayName("enum has exactly 3 values")
    void enumValues() {
        assertEquals(3, HashAlgorithm.values().length);
    }

    @Test
    @DisplayName("valueOf returns correct enum constants")
    void valueOfWorks() {
        assertEquals(HashAlgorithm.SHA_256, HashAlgorithm.valueOf("SHA_256"));
        assertEquals(HashAlgorithm.SHA_512, HashAlgorithm.valueOf("SHA_512"));
        assertEquals(HashAlgorithm.MD5, HashAlgorithm.valueOf("MD5"));
    }
}
