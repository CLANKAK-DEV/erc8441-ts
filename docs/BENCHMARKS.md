# Benchmarks

**Measured on this machine:** Apple M2, 8 cores, 16 GB, macOS 14.5, Node v22.23.2, one thread, 16 December 2026. Other machines give other numbers.

Libraries: @noble/curves 2.5.0, @noble/hashes 2.5.0, @noble/post-quantum 0.8.0.

```shell
node scripts/bench.ts        # 5 runs
node scripts/bench.ts 9      # 9 runs
```

Median of 5 runs after one warm-up run, smallest and largest run in brackets. The one-minute load average was 5.1 at the start and 4.8 at the end, so the machine was not idle. A second run right after it gave medians within 7%.

| Operation | Scheme 1, ms | Scheme 3, ms | Scheme 3 / scheme 1 |
| --- | ---: | ---: | ---: |
| generate (one stealth address) | 2.33 (2.31 to 2.39) | 2.48 (2.45 to 2.49) | 1.07 |
| announce (build the calldata) | 0.0127 (0.0123 to 0.0138) | 0.0929 (0.0921 to 0.0933) | 7.33 |
| scan (1,000 announcements) | 1682 (1673 to 1705) | 1850 (1835 to 1863) | 1.10 |
| one-time key (one payment) | 1.90 (1.90 to 2.26) | 2.79 (2.77 to 2.91) | 1.47 |

## What is measured

- **Scheme 3** is this package.
- **Scheme 1** is the baseline in `bench/classic.ts`, on the same `@noble` libraries. It is not part of the package.
- **generate** pays one meta-address, with fresh randomness.
- **announce** only builds the calldata, with the view tag as the metadata. It sends nothing. Scheme 3 calldata is larger.
- **scan** runs over 1,000 announcements of which one is for the recipient. Most of the time is the secp256k1 step, which both schemes need for every announcement.
- **one-time key** starts from the raw keys and one announcement, and checks that the key controls the address. For scheme 3 it includes expanding the ML-KEM key from its seed, which a wallet that uses `createReceiver` does only once.

The script stops with an error when a scan does not find exactly the one payment.

Sizes, a scan of 10,000 announcements and the cost of each step are in [`bench/RESULTS.md`](../bench/RESULTS.md), measured on another machine with other library versions. Do not compare its times with the ones here.
