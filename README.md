# PacketEye

Reads a packet capture and tells you, in plain words, what looks wrong and which packets prove it. Drop in a .pcap or .pcapng: it is read in your browser and goes nowhere.

Live: https://packeteye.vercel.app

## What it does

- Reads pcap and pcapng (Ethernet, Linux cooked, raw IP, loopback), up to 120 MB and 300,000 packets
- Finds beaconing, DNS tunnelling, generated domain names, fast-flux, ARP spoofing, name poisoning, internal sweeps, logins in the clear, and data hidden in ping or cookies
- Fingerprints TLS clients (JA4) and scores unusual flows, with the reason for each score
- Each alert says what happened, cites the frame numbers, and gives a Wireshark filter, a Suricata rule and block commands to review before use
- Tells the capture in time order: one step per stage of an intrusion, placed where its first alert begins. It only rearranges the alerts; a step opens its alert
- Follow a stream or open any frame's bytes. Logins and cookies are hidden until you ask
- Exports Wireshark filters, Suricata rules, an nftables script, SARIF and CSV, with credentials hidden
- An ignore list (.packeteye.yaml) for names and alert types you accept
- Three simulated lab captures to try it without a file
- `/rigor` also measures 13 public Wireshark sample captures when you run `node scripts/fetch-real.mjs <folder>` then `REAL_CAPS=<folder> npm run rigor`. Result: 3 of 8 described attacks found, 5 of 5 ordinary captures clean
- Also runs a live simulator with rules, a what-if lab and Telegram alerts

## Measured

The Measured page lists every figure from one run of `npm run rigor`, the inputs it used, and what is not covered. Those inputs are generated. No real-world capture has been run through them.

## Run

```
npm install
npm run build && npm start
```

Starts on port 8080. To watch a live interface (Linux, needs `tcpdump` and raw-socket permission): `sudo CAPTURE_INTERFACE=eth0 npm start`. Needs Node 22.13 or newer. Set `ADMIN_TOKEN`, or the attack, live-mode, threshold and rule routes are open.

MIT.
