"""Plain-language explanations and next steps for each alert.

Written for an operator who is not a security specialist: short sentences, no jargon, concrete
actions. These templates are also the fallback when no language model is available.
"""

from __future__ import annotations

from dataclasses import dataclass

from .detect import Alert

CONTACTS = [
    ("CISA (24/7)", "report@cisa.gov · 1-888-282-0870 · cisa.gov/report"),
    ("FBI", "your local field office (fbi.gov/contact-us/field-offices) or ic3.gov"),
    ("WaterISAC", "waterisac.org (if your utility is a member)"),
    ("State", "your state drinking water program"),
]

REPORT_STEP = "Report it to CISA (report@cisa.gov or 1-888-282-0870) and tell your state drinking water program."
MANUAL_STEP = "If anything looks wrong, switch the affected process to manual control while you check."


@dataclass
class Explanation:
    what: str
    why: str
    steps: list[str]


def _num(v) -> str:
    return f"{v:g}" if isinstance(v, float) else str(v)


def explain(a: Alert) -> Explanation:
    f = a.facts
    match (a.detection, a.variant):
        case ("D1", "device"):
            maker = f.get("vendor") or "unknown maker"
            return Explanation(
                f"A device that was not seen before joined the network: {a.src} ({maker}, MAC {f.get('mac') or 'unknown'}).",
                "Attackers sometimes plug in a small computer or a laptop to reach the control system. "
                "It can also be new equipment or a contractor's laptop.",
                [
                    "Find out who owns this device. Ask staff and contractors.",
                    "If nobody recognizes it, unplug it from the network. Keep it as it is (do not wipe it).",
                    "If it is legitimate, add it to your asset list.",
                ],
            )
        case ("D1", "pair"):
            service = f.get("service") or "unknown service"
            return Explanation(
                f"{a.src} contacted {a.dst} on port {f['port']} ({service}). "
                "These two devices did not talk this way during the learning period.",
                "A new connection to control equipment can be planned maintenance, or someone exploring the network.",
                [
                    "Ask whether maintenance or new software explains this connection.",
                    f"If not, find the device {a.src} and check who is using it.",
                    "More new connections from the same device are a bad sign: treat it as an incident.",
                ],
            )
        case ("D2", "writer"):
            return Explanation(
                f"{a.src} sent a command that changes values ({f['function']}) to {a.dst}. "
                f"During the learning period, {a.src} never changed anything on {a.dst}.",
                "Changing values in a PLC or RTU changes how the plant runs. "
                "Normally only your HMI or SCADA computer does this.",
                [
                    f"Check the HMI now: did a setpoint, pump state or alarm limit change on {a.dst}?",
                    f"If you do not recognize {a.src}, disconnect it from the control network.",
                    MANUAL_STEP,
                    REPORT_STEP,
                ],
            )
        case ("D3", variant):
            name = f" ({f['tag']})" if f.get("tag") else ""
            kind = "coil" if "COIL" in f.get("function", "") else "register"
            where = f"{kind} {f['address']}{name} on {a.dst} (unit {f['unit']})"
            if variant == "limit":
                if f["min"] is None:
                    limits = f"at most {_num(f['max'])}"
                elif f["max"] is None:
                    limits = f"at least {_num(f['min'])}"
                else:
                    limits = f"{_num(f['min'])} to {_num(f['max'])}"
                what = f"{a.src} set {where} to {_num(f['value'])}. Your safe range for this value is {limits}."
            elif variant == "range":
                what = (
                    f"{a.src} set {where} to {_num(f['value'])}. "
                    f"During the learning period it always stayed between {_num(f['low'])} and {_num(f['high'])}."
                )
            else:
                what = (
                    f"{a.src} changed {where} to {_num(f['value'])}. "
                    f"Nobody changed this {kind} during the learning period."
                )
            return Explanation(
                what,
                "If this value controls chemical dosing, tank levels or pumps, a wrong value can make the water "
                "unsafe or damage equipment.",
                [
                    "Look at the HMI and confirm the current value. Ask the operator on duty if they changed it.",
                    "If nobody did, set it back to the normal value and switch that process to manual control.",
                    "Test the water now (for example chlorine residual and pH).",
                    "Disconnect remote access to the control system if you can do it safely.",
                    REPORT_STEP,
                ],
            )
        case ("D4", "hour"):
            usual = ", ".join(f"{h:02d}:00" for h in f["usual_hours"])
            return Explanation(
                f"{a.src} changed values on {a.dst} at {f['local_time']}. "
                f"During the learning period, changes like this happened only around {usual}.",
                "Changes at odd hours can mean someone is using stolen access while nobody is watching.",
                [
                    "Ask whether anyone was working at that time, on site or remotely.",
                    f"Check on the HMI what changed on {a.dst}.",
                    "If nobody was working: switch to manual control, disconnect remote access and call CISA.",
                ],
            )
        case ("D5", variant):
            effect = {
                "restart": "This restarts the device. While it restarts, it stops controlling the process.",
                "stop": "This makes the device stop its normal work.",
                "program": "This changes or loads the device program. A changed program can make the device "
                "do something different from what the HMI shows.",
            }[variant]
            return Explanation(
                f"{a.src} sent {f['function']} to {a.dst} ({f['protocol'].upper()}). {effect}",
                "Restarting, stopping or reprogramming a controller is normal only during planned maintenance.",
                [
                    "Confirm right away whether a technician or integrator is doing planned work.",
                    "If not, check on site that the process is running and be ready to run it by hand.",
                    "Do not reprogram or reset anything until you know who did this. Keep a copy of the "
                    "device program if you can.",
                    REPORT_STEP,
                ],
            )
        case ("D6", "tool"):
            where = "a control system computer" if f.get("ot") else "a computer"
            return Explanation(
                f"{a.src}, {where}, contacted {f['tool']} remote access servers ({f['name']}).",
                f"{f['tool']} lets someone outside take control of this computer. Remote access software on plant "
                "computers is one of the most common ways attackers reach water system controls.",
                [
                    f"Find out who installed or used {f['tool']} on {a.src}, and why.",
                    "If it is not approved, close it, uninstall it and disconnect this computer from the internet.",
                    "Change the passwords used on this computer.",
                    "If remote access is needed, use a VPN with multi-factor authentication, turned on only when needed.",
                ],
            )
        case ("D6", "inbound"):
            return Explanation(
                f"A computer on the internet ({a.src}) connected to {a.dst} using {f['tool']} (port {f['port']}).",
                "Anyone on the internet can try to log in to this service. Several water systems were attacked "
                "this way.",
                [
                    "Block this access on your firewall or router now (ask your IT provider or integrator).",
                    f"Check who logged in to {a.dst} recently and change its passwords.",
                    "If remote access is needed, use a VPN with multi-factor authentication instead.",
                    REPORT_STEP,
                ],
            )
        case ("D6", "internal"):
            return Explanation(
                f"{a.src} opened a {f['tool']} session to {a.dst}. This did not happen during the learning period.",
                "Remote sessions inside the network are how attackers move from office computers to the control system.",
                [
                    f"Ask who used {f['tool']} from {a.src} and why.",
                    "If nobody knows, disconnect both computers from the network and check them.",
                ],
            )
        case ("D7", "scan"):
            ports = f" including control ports {', '.join(map(str, f['ot_ports']))}" if f["ot_ports"] else ""
            return Explanation(
                f"{a.src} tried to reach {f['targets']} different devices in {f['window']} seconds{ports}.",
                "Attackers map a network like this before they attack. An IT inventory tool can also do it.",
                [
                    f"Find out who uses {a.src} and whether a scan was planned.",
                    f"If not, disconnect {a.src} from the network and have it checked for malware.",
                    "Watch for alerts about new connections or commands from the same device.",
                ],
            )
        case ("D7", "identify"):
            return Explanation(
                f"{a.src} asked {a.dst} for its make, model and firmware ({f['function']}).",
                "Attackers do this to learn which devices they can attack. Your HMI does not normally do it.",
                [
                    f"Find out who uses {a.src} and whether an integrator is doing an inventory.",
                    f"If not, disconnect {a.src} from the control network.",
                ],
            )
        case ("D8", "inbound"):
            service = f" ({f['service']})" if f.get("service") else ""
            return Explanation(
                f"A computer on the internet ({a.src}) connected to control device {a.dst} on port {f['port']}{service}.",
                "Control devices should never be reachable from the internet. Attackers search for them all the time; "
                "in 2023 they took over internet-exposed PLCs at several US water utilities.",
                [
                    "Block this access on your firewall or router now (ask your IT provider or integrator).",
                    f"Check on the HMI whether anything changed on {a.dst}.",
                    "Change the device password, especially if it is still the factory default.",
                    REPORT_STEP,
                ],
            )
        case ("D8", "outbound"):
            return Explanation(
                f"Control device {a.src} connected to {a.dst} on the internet (port {f['port']}).",
                "Control devices rarely need the internet. This can be remote access software, malware, or a device "
                "sending data to its maker.",
                [
                    f"Ask your integrator whether {a.src} should talk to the internet at all.",
                    "If not, block it on the firewall.",
                    f"If {a.src} is a computer, check it for remote access software and malware.",
                ],
            )
    raise ValueError(f"no explanation for {a.detection}/{a.variant}")
