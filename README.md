# entropy
> **Chunk-based Shannon Entropy Analyzer for Binary & Malware Analysis**

**Language:** English | [Italiano](README.it.md)

A command-line tool written in **C** for static analysis of executables and binary files using Shannon entropy. It scans targets across byte chunks to pinpoint encrypted, compressed, or packed sections, reporting the overall global entropy of the file upon completion.

The repository also includes a reference implementation in **Python**, designed to clearly illustrate how the mathematical formula translates into code.

---

## Quick Start

### 1. CLI Utility (`entropy.c`)
Reads the target file in configurable byte chunks (`window_size`), flags offset ranges exceeding the entropy threshold (`threshold`), and accumulates byte frequencies in a single pass to compute global entropy.

```bash
# Compile
gcc -O2 entropy.c -o entropy -lm

# Run
./entropy <filename> [threshold] [window_size]
```

**Arguments:**
* `<filename>`: Path or name of the file to analyze.
* `[threshold]`: *(Optional, default: `6.5`)* Detection threshold ranging from `0.0` to `8.0`.
* `[window_size]`: *(Optional, default: `512`)* Size in bytes of each scanning chunk.

<p align="center">
  <img src="assets/demo_output.png" alt="entropy CLI output example" width="700">
</p>

### 2. Reference Script (`entropy.py`)
An educational implementation focused on code readability. It computes the global entropy of a string or file, with inline comments mapping each step directly to Shannon's formula.

```bash
python3 entropy.py [-s "string"] | [-f <filename>]
```

---

## Cybersecurity Use Cases

In static analysis and initial triage, Shannon entropy serves as a fast heuristic to detect obfuscated or encrypted data and narrow down which offsets to prioritize during reverse engineering:

* **Malware & Shellcode Analysis:** Identifies packed sections, encrypted payloads, or cryptographic constants (such as AES S-boxes, which reach maximum entropy by containing all 256 distinct byte values) hidden inside legitimate code.
* **Ransomware & Forensics:** Detects compromised files or sudden entropy spikes in buffers written to disk and memory during encryption routines.
* **Network Threat Hunting:** Flags data exfiltration or DNS tunneling traffic by measuring the randomness of payloads and subdomains.

---

## Practical Sample Analysis: Why Chunking Matters

To demonstrate the effectiveness of chunk-based scanning over a simple global calculation—as well as its inherent limitations—the `samples/` directory includes `build_samples.sh`. This script generates and compiles 5 benign binary artifacts (**Baseline**, **AES-256 Staged**, **AES-256 Stageless PE**, **AES-256 Stageless Raw**, and a **custom C loader with RC4**), alongside a legitimate PNG image (`06_shannon_portrait.png`) to test for false positives.

*(Tests were conducted by adapting `window_size` to the granularity of each sample, using smaller windows for compact payloads; qualitative labels follow these ranges: **Low** `< 5.0`, **Medium** `5.0–6.5`, **High** `6.5–7.9`, **Maximum** `> 7.9`).*

### Results Comparison

| Artifact (`samples/`) | Technique / Format | Global Entropy | Peak Entropy (Chunk) | Analysis Outcome |
| :--- | :--- | :---: | :---: | :--- |
| **`01_baseline_exec.elf`** | None (unencoded `linux/x64/exec` payload) | **Low** (`3.0544`) | **Low** (`4.4218`) | No regions exceed the detection threshold (`6.5`). |
| **`02_aes256_staged.exe`** | Meterpreter **Staged** + **AES-256** (PE template) | **Low** (`1.4749`) | **Medium** (`6.1284`) | The encrypted stager is tiny compared to the surrounding PE template: global entropy stays very low, while the payload chunk clearly stands out. |
| **`03_aes256_stageless.exe`** | Meterpreter **Stageless** + **AES-256** (PE template) | **Medium** (`6.1264`) | **High** (`7.5414`) | Even with a large payload, PE headers, resources, and zero-padding dilute global entropy below threshold; chunk scanning immediately isolates the encrypted sections. |
| **`04_aes256_stageless_raw.bin`** | Same **Stageless** + **AES-256** payload in **Raw** format | **Maximum** (`7.9993`) | **High** (`7.6793`) | **Theoretical ceiling:** zero PE container overhead; pure ciphertext with a nearly uniform byte distribution. |
| **`05_rc4_custom_loader.elf`** | **Custom C loader**: **RC4**-encrypted shellcode (49 B) + stack decryption & execution (`-z execstack`) | **Low** (`4.9777`) | **Low** (`4.7679`) | **Entropy lower bound:** a 49-byte encrypted shellcode is statistically too short to produce an isolated anomaly spike. |
| **`06_shannon_portrait.png`** | Legitimate PNG image (**DEFLATE** compression) | **Maximum** (`7.9859`) | **High** (`7.6490`) | **Legitimate false positive:** compressed streams exhibit statistical randomness indistinguishable from AES-256 encryption. |

### Key Takeaways

1. **Container Dilution (PE/ELF Overhead):** Comparing `04_aes256_stageless_raw.bin` (`7.9993`) and `03_aes256_stageless.exe` (`6.1264`)—which contain the exact same AES-256 encrypted payload—shows how wrapping ciphertext inside a PE template drops global entropy below the default threshold (`6.5`) due to headers, import tables, and `0x00` alignment padding. This effect is even more pronounced in the *staged* sample (`02_aes256_staged.exe`, `1.4749` global vs `6.1284` in the stager chunk).
2. **Lower Bound on Ultra-Compact Payloads (`05_rc4_custom_loader.elf`):** When the encrypted shellcode is extremely small (only **49 bytes** of RC4 ciphertext inside a compiled ELF with a plaintext decryption stub and stack execution via `-z execstack`), **neither global entropy (`4.9777`) nor chunk scanning (`4.7679`) flags an anomaly**. On small windows (e.g., 64 bytes), the theoretical ceiling drops to "log_2(64) = 6.0" and such a short sample cannot saturate all 256 byte values, illustrating how minimalist payloads can completely evade entropy-based heuristics.
3. **Limitations of Entropy as a Standalone Metric (False Positives):** Testing `06_shannon_portrait.png` (a portrait of Claude Shannon, `7.9859` global) highlights that entropy measures byte randomness, not maliciousness: DEFLATE-compressed data yields values nearly identical to AES-256. In practice, high entropy must always be correlated with header inspection, section layout, or magic bytes.

### Reproducing the Tests

```bash
sudo apt install metasploit-framework
cd samples/
bash build_samples.sh
```

> **Security Note:** All generated executable samples perform benign actions (`echo "hello"` or test stagers), yet they will still be flagged by antivirus software due to known `msfvenom` signatures and shellcode execution stubs on an executable stack. Run these tests inside an isolated VM or add an AV exclusion for the `samples/` directory.

---

## Mathematical Background

Shannon entropy measures the randomness (uncertainty) of a data sequence by quantifying how uniformly byte values are distributed: structured data or plaintext yields low entropy, whereas compressed or encrypted data approaches the theoretical maximum.

Given a sequence **X** of **N** bytes, Shannon entropy **H(X)** is defined as:

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/shannon-entropy_dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/shannon-entropy_light.svg">
    <img alt="Shannon Entropy Formula" src="assets/shannon-entropy_light.svg">
  </picture>
</p>

Where:
* **xᵢ** represents each of the **256 possible byte values** (from `0x00` to `0xFF`).
* **P(xᵢ) = count(xᵢ) / N** is the empirical probability (relative frequency) of byte **xᵢ** within the analyzed block.
* **log₂** expresses the result in **bits per byte**, bounding the output between **0.0** (all bytes identical) and **8.0** (all 256 byte values equally distributed). *(By convention, `0 · log₂(0) = 0` for byte values absent from the block).*
