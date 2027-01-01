# CNNP Laboratory — 25220040072

This repository layout contains 24 numbered experiment directories. Each includes its original PDF guide (unchanged contents, renamed file), reconstructed Python code, guide notes and separate evidence folders.

- **screenshots/** — individual genuine screenshots, descriptively named.
- **logs/** — command results, validation and failure details.
- **captures/** — real PCAP/PCAPNG files for Wireshark.
- **reports/PASS_FAIL.csv** — consolidated execution status.

No attempt or stage directories. All retries clear and recreate only the current experiment's three generated evidence folders, leaving its guide and code unchanged. The stage order in the original guide is still followed internally. Source and evidence hashes are checked before resuming.

## Run on Arch Linux with Niri
Install tools if missing:
```sh
sudo pacman -Syu --needed python gcc iproute2 iputils ethtool tcpdump wireshark-cli wireshark-qt iperf3 openssl nftables dhcp dhclient grim chromium dnsmasq
```
Do not enable DHCP/dnsmasq system services for this lab. From a visible terminal in Niri:
```sh
sha256sum -c SHA256SUMS
sudo -v
./run_all.sh --fresh --retries 2
```
The checksum manifest describes the distributed clean archive. It is not expected to match generated report files after a run. Use --fresh only to intentionally clear generated evidence for all experiments. Resume a failed run without --fresh:
```sh
./run_all.sh --retries 2
```
Keep private windows off-screen; the runner takes genuine full-desktop screenshots. Wireshark opens actual captures with relevant filters and verifies matching packets and Niri window focus before screenshot capture. Inspect packet details visually. Evidence is not fabricated.

## Submission
Open reports/PASS_FAIL.csv and inspect the actual screenshots before submitting. Do not represent NOT_RUN or FAIL experiments as completed. Some guides reference unsupplied external lab assets; see LIMITATIONS.md. The clean archive has no successful-execution evidence. The Niri/privileged/browser integration still needs your local verification.

If your professor permits GitHub submission, use a private repository unless the professor requires public access. Review screenshots and packet files for personal or unrelated data and make sure you have permission to redistribute the supplied guides. The .gitignore excludes only temporary/cache files; genuine screenshots, logs and captures are not ignored. Do not upload credentials.
