# PacketEye

Network intrusion detection that explains every alert in plain language. Behaviour detectors, Suricata-style rules, JA4 TLS fingerprints and an unsupervised model run in one sensor, from a live capture, a pcap file, or a simulator.

Live: https://packeteye.vercel.app (in the browser, nothing leaves your machine)

## What it does

- Behaviour detectors for attacks like port scans, plus Suricata-style rules you can edit
- Fingerprints TLS clients with JA4 and flags what looks unusual with an unsupervised model
- Explains every alert in plain language, and lets you triage it with a status and a note
- Reads a live interface, an uploaded pcap file, or a built-in simulator
- Rewinds the last five minutes of traffic
- A what-if lab to move thresholds and launch simulated attacks, slow ones included
- Sends high and critical alerts to Telegram

## Run

```
npm install
npm run build && npm start
```

That starts the simulator on port 8080. To watch a real interface (Linux, needs `tcpdump` and raw-socket permission):

```
sudo CAPTURE_INTERFACE=eth0 npm start
```

`npm run dev` gives hot reload. `npm run evaluate` and `npm run benchmark` rebuild the detection numbers. Needs Node 22.13 or newer.

Set `ADMIN_TOKEN`, or the attack, live-mode, threshold and rule routes are open.

MIT.
