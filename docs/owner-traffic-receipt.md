# Accuracy receipt from your own traffic

This makes one [detector accuracy receipt](detector-accuracy-receipts.md) from
real packets on a Linux computer and network you own, for issue
[#1418](https://github.com/bartytime4life/MEGALODON/issues/1418). It takes
about 25 minutes, most of it ordinary computer use.

`tcpdump` captures and `tools/owner_traffic_case.py` reduces each packet to
event metadata as it arrives. No packet bytes and no digest of them are stored.
The recordings hold private addresses, so keep them on that computer. The
receipt holds counts.

## What is recorded

| Case | What you do | Label for `PORT_SCAN` |
| --- | --- | --- |
| `ordinary-use` | Use the computer normally for 20 minutes | negative |
| `fast-scan` | Try 40 TCP ports on another device you own, about 20 a second | positive |
| `slow-scan` | Try the same ports, about one a second | positive |

`SYN_FLOOD` and `DNS_TUNNELING` are negative in all three. The labels are fixed
in the tool before anything is recorded. The slow scan is outside the rule's
five second window, so a miss there is the expected result. A long ordinary
name lookup can raise a false `DNS_TUNNELING` alarm. Both belong in the receipt.

## Steps

Run these in one terminal, from a checkout of the revision under test.

1. Name the other device and prepare a private folder. Replace the address.

   ```bash
   TARGET=192.168.1.50
   RUN=~/megalodon-owner-traffic; mkdir -m 700 "$RUN" "$RUN/receipt"
   IFACE=$(ip -o route get "$TARGET" | sed -n 's/.* dev \([^ ]*\).*/\1/p')
   record() { sudo timeout --foreground -s INT "$2" tcpdump -i "$IFACE" -s 320 -U -w - \
     "$(python3 -B tools/owner_traffic_case.py filter)" 2>"$RUN/$1.txt" |
     python3 -B tools/owner_traffic_case.py record "$1" "$RUN"; }
   scan() { for p in $(seq 8000 8039); do
     timeout 0.5 bash -c ": </dev/tcp/$TARGET/$p" 2>/dev/null & sleep "$1"; done; wait; }
   ```

2. Record 20 minutes of ordinary use.

   ```bash
   sudo -v && record ordinary-use 1200
   ```

3. Record both scans.

   ```bash
   sudo -v && { (sleep 3; scan 0.05) & record fast-scan 10; wait; }
   sudo -v && { (sleep 3; scan 1) & record slow-scan 55; wait; }
   ```

4. Build the corpus and write the receipt.

   ```bash
   python3 -B tools/owner_traffic_case.py build "$RUN" "$RUN/corpus" --owner-authorized &&
   python3 -B -m megalodon.evaluation accuracy-receipt --corpus "$RUN/corpus" \
     --source-commit "$(git rev-parse HEAD)" --source-tree "$(git rev-parse 'HEAD^{tree}')" \
     --out "$RUN/receipt" >/dev/null && ls "$RUN/receipt"
   ```

## When it refuses

| Code | Meaning |
| --- | --- |
| `CAPTURE_NOT_PCAP`, `NOTHING_RECORDED` | tcpdump did not start or saw nothing. Read the case's `.txt` file. |
| `NO_TCPDUMP_COUNTS` | tcpdump did not close normally, so the capture loss is unknown. Record that case again. |
| `COUNTS_DISAGREE` | tcpdump's count is not the number of packets recorded. Record that case again. |
| `SCAN_NOT_SEEN` | Fewer than 36 of the 40 ports appear. Check the address and record that case again. |
| `ALREADY_RECORDED` | A recording is never replaced. Remove that case's three files first. |

## What it does not show

One computer, one session and three cases are not representative traffic, and
the counts are not an error rate. Nobody inspects the ordinary use packet by
packet. Only IPv4 TCP packets without ACK or RST and DNS over UDP port 53 are
recorded, because those are what the three core rules examine. IPv6, encrypted
DNS and misses of `SYN_FLOOD` and `DNS_TUNNELING` are not measured.
