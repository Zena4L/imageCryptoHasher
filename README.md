# imageCryptoHasher

A standalone, zero-dependency Java library for computing cryptographic content hashes. Designed for content-addressable storage and file deduplication systems.

## Features

- **Zero runtime dependencies** — pure Java, uses only `java.security.MessageDigest`
- **Pluggable algorithms** — SHA-256 (default), SHA-512, MD5
- **Stream support** — hash large files in 8KB chunks without full memory buffering
- **Thread-safe** — stateless implementation, safe for concurrent use
- **Java 17+** compatible

## Installation

### Local install

```bash
mvn clean install
```

### Maven dependency

```xml
<dependency>
    <groupId>com.clement</groupId>
    <artifactId>imageCryptoHasher</artifactId>
    <version>1.0-SNAPSHOT</version>
</dependency>
```

## Usage

### Basic hashing

```java
ContentHasher hasher = new CryptographicHasher();

byte[] fileBytes = Files.readAllBytes(Path.of("image.png"));
HashResult result = hasher.hash(fileBytes);

System.out.println(result.hexHash());         // "a3f2b8c1..."
System.out.println(result.algorithm());        // SHA_256
System.out.println(result.bytesProcessed());   // 2048576
System.out.println(result.computationTime());  // PT0.008S
```

### Streaming large files

```java
ContentHasher hasher = new CryptographicHasher();

try (InputStream is = new FileInputStream("large-file.mp4")) {
    HashResult result = hasher.hash(is);
}
```

### Specifying an algorithm

```java
ContentHasher hasher = new CryptographicHasher(HashAlgorithm.SHA_512);

// All calls use SHA-512 by default
HashResult result = hasher.hash(bytes);

// Or override per call
HashResult md5 = hasher.hash(bytes, HashAlgorithm.MD5);
```

## API

| Class | Description |
|-------|-------------|
| `ContentHasher` | Strategy interface for computing content hashes |
| `CryptographicHasher` | Default implementation using `MessageDigest` |
| `HashAlgorithm` | Enum: `SHA_256`, `SHA_512`, `MD5` |
| `HashResult` | Immutable record: `hexHash`, `algorithm`, `bytesProcessed`, `computationTime` |

## Building

```bash
mvn clean test       # run tests
mvn clean install    # install to local .m2 repository
```

## License

MIT
