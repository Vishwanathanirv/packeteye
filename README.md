# PacketEye

Network intrusion detection that explains every alert in plain language. Behaviour detectors, Suricata-style rules, JA4 TLS fingerprints and an unsupervised model run in one sensor, from a live capture, a pcap file, or a simulator.

Live: https://packeteye.vercel.app (in the browser, nothing leaves your machine)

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

## Limits

- The detection numbers come from simulated traffic with known attacks. They show the detectors catch those patterns, not how they behave on your network.
- Slow, low attacks can stay under the thresholds.
- It reads headers and TLS handshakes, not encrypted content.
- With no `ADMIN_TOKEN` set, the attack, live-mode, threshold and rule routes are open.

MIT.
