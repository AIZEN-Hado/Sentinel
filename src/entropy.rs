/// Shannon entropy in bits per byte (0.0 to 8.0).
///
/// Four interleaved histograms break the store-to-load dependency a single
/// counter table creates when the same byte repeats, which is what makes the
/// naive loop slow. Counts are u32, so input must be under 4 GiB.
pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut h = [[0u32; 256]; 4];
    let chunks = data.chunks_exact(4);
    let rem = chunks.remainder();
    for c in chunks {
        h[0][c[0] as usize] += 1;
        h[1][c[1] as usize] += 1;
        h[2][c[2] as usize] += 1;
        h[3][c[3] as usize] += 1;
    }
    for &b in rem {
        h[0][b as usize] += 1;
    }
    let n = data.len() as f64;
    let mut e = 0.0;
    #[allow(clippy::needless_range_loop)]
    for i in 0..256 {
        let c = h[0][i] + h[1][i] + h[2][i] + h[3][i]; // 4 tables, one index
        if c > 0 {
            let p = c as f64 / n;
            e -= p * p.log2();
        }
    }
    e
}

/// Reference implementation used by tests.
#[cfg(test)]
pub fn entropy_naive(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut h = [0u32; 256];
    for &b in data {
        h[b as usize] += 1;
    }
    let n = data.len() as f64;
    h.iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

/// True if the first bytes match a common compressed or media container.
/// Those are legitimately high-entropy, so they must not look like ransomware.
pub fn looks_compressed(head: &[u8]) -> bool {
    const MAGICS: &[&[u8]] = &[
        b"PK\x03\x04", b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00", b"\x28\xb5\x2f\xfd", b"7z\xbc\xaf",
        b"Rar!", b"\xff\xd8\xff", b"\x89PNG", b"GIF8", b"RIFF", b"%PDF", b"OggS", b"fLaC",
        b"ID3", b"\x1a\x45\xdf\xa3",
    ];
    MAGICS.iter().any(|m| head.starts_with(m)) || (head.len() >= 8 && &head[4..8] == b"ftyp")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zeros_have_no_entropy() {
        assert_eq!(entropy(&[0u8; 1000]), 0.0);
    }

    #[test]
    fn uniform_bytes_have_eight_bits() {
        let d: Vec<u8> = (0..4096).map(|i| (i % 256) as u8).collect();
        assert!((entropy(&d) - 8.0).abs() < 1e-9);
    }

    #[test]
    fn matches_naive_on_odd_lengths() {
        let d: Vec<u8> = (0..10007u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
        assert!((entropy(&d) - entropy_naive(&d)).abs() < 1e-12);
    }

    #[test]
    fn detects_compressed_headers() {
        assert!(looks_compressed(b"PK\x03\x04rest"));
        assert!(looks_compressed(b"\0\0\0\x18ftypmp42"));
        assert!(!looks_compressed(b"plain text here"));
    }
}

#[cfg(test)]
mod bench {
    use super::*;
    use std::time::Instant;

    // Run with: cargo test --release -- --ignored --nocapture bench_entropy
    #[test]
    #[ignore]
    fn bench_entropy() {
        let random: Vec<u8> = (0..65536u32).map(|i| (i.wrapping_mul(2654435761) >> 11) as u8).collect();
        let repeated = vec![0x41u8; 65536];
        for (name, d) in [("random-ish 64KB", &random), ("one repeated byte 64KB", &repeated)] {
            let iters = 20_000;
            let t = Instant::now();
            let mut a = 0.0;
            for _ in 0..iters { a += std::hint::black_box(entropy_naive(std::hint::black_box(d))); }
            let naive = t.elapsed().as_secs_f64();
            let t = Instant::now();
            let mut b = 0.0;
            for _ in 0..iters { b += std::hint::black_box(entropy(std::hint::black_box(d))); }
            let fast = t.elapsed().as_secs_f64();
            let gb = 65536.0 * iters as f64 / 1e9;
            println!("{name:24} naive {:5.2} GB/s | 4-way {:5.2} GB/s | speedup {:.2}x ({})",
                gb / naive, gb / fast, naive / fast, if (a - b).abs() < 1e-6 { "same result" } else { "MISMATCH" });
        }
    }
}
