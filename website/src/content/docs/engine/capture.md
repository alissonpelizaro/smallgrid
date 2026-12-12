---
title: Capture network traffic
description: Where to listen on a small plant network, how to get a copy of the traffic safely with a mirror port or a TAP, and how to record it.
---

The engine works on recordings of network traffic (capture files). This sheet explains where to capture, how to get a copy of the traffic without touching the process, and how to record it.

> [!CAUTION]
> Plan any change to a control network with your operations lead and your SCADA integrator, in a maintenance window, with a way to roll back. Configuring a mirror port is usually harmless, but a mistake on a switch can interrupt the network.

## Where to listen

You want to see the conversations between the HMI or SCADA server and the controllers, and anything that crosses between the control network and the outside.

1. **The switch the HMI and the PLCs connect to.** This shows the control traffic: polling, writes, program changes.
2. **The link between the control network and the office network or the internet** (usually the firewall or router). This shows remote access and internet connections.

On a small plant both are often the same switch. If you can only pick one, pick the switch that carries HMI-to-PLC traffic.

## Get a copy of the traffic

### Option A: mirror port (SPAN)

Most managed switches can copy the traffic of some ports, or of a VLAN, to another port. This is called port mirroring or SPAN. You connect the capture computer to that mirror port.

- It needs a **managed** switch. Unmanaged switches cannot mirror.
- The switch copies traffic in software. Under heavy load it may drop copies; on a small plant network this is rarely a problem.
- Ask your integrator or check the switch manual for "port mirroring" or "SPAN".

### Option B: network TAP

A TAP is a small box placed on a network cable that copies everything passing through it to a monitor port. Use it when the switch is unmanaged or nobody can change its configuration.

- Installing a TAP means unplugging the cable for a moment, so do it in a maintenance window.
- Choose a passive TAP, or one that keeps the link up if it loses power.

### Option C: on the HMI or SCADA computer itself

If neither option is possible, you can record on the HMI or SCADA server with Wireshark. You only see that computer's traffic, and installing software on a control computer needs your vendor's approval. Treat this as a short-term measure.

## Prepare the capture computer

Any laptop or small PC works. Use a dedicated computer if you can.

- Use a **second network port** (a USB Ethernet adapter is fine) for the mirror or TAP, and give that port **no IP address**. It only listens, and it cannot be reached through that port.
- On Linux, bring the port up without an address:

  ```bash
  sudo ip link set eth1 up
  ```

- Keep the computer's clock correct (NTP). Times in the reports come from the capture.

## Record the traffic

The engine reads standard pcap and pcapng files. Record in hour-long files, so each file is small and you can analyze them as they are closed.

### Linux and macOS: tcpdump

```bash
sudo tcpdump -i eth1 -s 0 -G 3600 -w 'plant-%Y%m%d-%H%M.pcap'
```

`-s 0` keeps whole packets, and `-G 3600` starts a new file every hour, named by date and time. Add `-Z $USER` to drop root privileges after the capture starts.

### Any system: dumpcap (comes with Wireshark)

```bash
dumpcap -i eth1 -b duration:3600 -b files:336 -w plant.pcapng
```

This writes a new file every hour and keeps the last 336 (two weeks), deleting older ones.

### Windows: Wireshark

1. **Capture › Options**, select the mirror port adapter.
2. On the **Output** tab, choose a folder and file name, tick **Create a new file automatically** after **1 hour**, and optionally **Use a ring buffer**.
3. Start the capture.

## How much to record

- **For the baseline:** at least 24 hours of normal operation, so the engine can learn when commands usually happen. A full week is better: it covers every shift and the weekend.
- **Afterwards:** keep recording, and analyze each day's files (see the [usage guide](/docs/engine/usage/)).

Check the size of the first hour's file and multiply. Small plant networks are mostly polling traffic and stay modest, but a busy office network on the same switch can make files much larger.

## Order and naming

When you pass several files to the engine, pass them **in time order**. Names that start with the date and time, as in the examples above, sort correctly, so a shell wildcard such as `plant-20270104-*.pcap` works.

## Handle captures with care

Capture files contain sensitive information about the plant: addresses, device models, sometimes passwords of old protocols that do not encrypt them.

- Store them on an encrypted disk, and delete them when you no longer need them.
- Do not upload them to public sites or send them by email.
- To share a capture for a bug report, anonymize it first, for example with `tcprewrite` from the tcpreplay project to rewrite addresses.
