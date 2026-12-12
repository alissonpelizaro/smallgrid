"""Content for the printable documents: contacts, incident response plan and tabletop exercises."""

from __future__ import annotations

from dataclasses import dataclass

# (field id, label, hint) for the emergency contacts form. Values are free text: name and phone.
CONTACT_FIELDS = (
    ("lead", "Incident lead", "The person in charge during a cyber incident, e.g. the chief operator"),
    ("backup", "Backup incident lead", "Who takes over if the lead cannot be reached"),
    ("manager", "Manager or board contact", "Who decides on spending and talks to the public"),
    ("integrator", "SCADA integrator or control system vendor", "Company, contact name, 24/7 phone"),
    ("it", "IT provider", "Company or person who looks after office computers and the router"),
    ("state", "State drinking water program", "Your primacy agency's phone number"),
    ("fbi", "FBI field office", "Find yours at fbi.gov/contact-us/field-offices"),
    ("police", "Local police / emergency management", "Non-emergency number; call 911 for emergencies"),
    ("insurance", "Cyber insurance", "Carrier, policy number and claims phone, if you have a policy"),
    ("waterisac", "WaterISAC", "Only if your utility is a member"),
)

CISA_CONTACT = "CISA (24/7): report@cisa.gov · 1-888-282-0870 · cisa.gov/report"


@dataclass(frozen=True)
class Scenario:
    id: str
    title: str
    needs_scada: bool
    situation: str
    injects: tuple[tuple[str, str], ...]
    questions: tuple[str, ...]
    good_signs: tuple[str, ...]


SCENARIOS: tuple[Scenario, ...] = (
    Scenario(
        "remote-takeover",
        "Someone else is moving the mouse on the HMI",
        True,
        "It is a weekday afternoon. The operator on duty sees the mouse pointer on the HMI move by itself. A "
        "remote control window is open, and the chemical feed setpoint is being changed.",
        (
            ("0:00", "The operator sees the pointer move and the setpoint change from its normal value to a value "
             "far above it."),
            ("0:05", "The operator sets the value back. A minute later the remote session closes."),
            ("0:30", "The integrator says nobody from their company was connected today."),
            ("2:00", "A resident calls about the taste of the water."),
        ),
        (
            "Who does the operator call first? Is that number written down next to the HMI?",
            "How do you disconnect remote access right now? Who knows how?",
            "How do you check that the water is safe? How fast can you get a sample result?",
            "Can you run chemical feed by hand while the HMI is checked? For how long?",
            "Who reports to CISA and the state, and who talks to residents?",
        ),
        (
            "The operator unplugs or disables remote access within minutes.",
            "Water quality is checked right away and chemical feed is run by hand if needed.",
            "CISA and the state program are called the same day.",
            "Nobody wipes or reinstalls the HMI before evidence is saved.",
        ),
    ),
    Scenario(
        "exposed-plc",
        "A strange message appears on a PLC screen",
        True,
        "An operator arriving for the morning shift finds a message from a hacker group on the screen of a "
        "control panel. The PLC behind it stopped answering the HMI overnight.",
        (
            ("0:00", "The message is on the panel. The HMI shows a communication alarm for that PLC."),
            ("0:20", "Your IT provider finds that the PLC was reachable from the internet with its factory password."),
            ("1:00", "The PLC program seems to have been erased or changed."),
            ("4:00", "The local news calls asking about a hack at the water plant."),
        ),
        (
            "Which processes does this PLC control, and can you run them by hand?",
            "Do you have a copy of the PLC program to reload? Who has it, and how fast can they come?",
            "How do you make sure no other device is reachable from the internet?",
            "Who talks to the press, and what do you say?",
        ),
        (
            "The affected process runs by hand while the PLC is restored.",
            "The PLC program is restored from a known good copy, not from the device itself.",
            "Internet access to all control equipment is blocked and every default password is changed.",
            "CISA is called; a single person speaks to the press.",
        ),
    ),
    Scenario(
        "ransomware-office",
        "Ransomware locks the office computers",
        False,
        "On Monday morning, the office computers show a ransom note. Billing, email and shared files cannot be "
        "opened. Nobody is sure yet whether the plant computers are affected.",
        (
            ("0:00", "Three office computers show the same ransom note."),
            ("0:30", "The billing system is down. Staff cannot reach their email."),
            ("1:00", "Someone asks whether the HMI computer is on the same network as the office."),
            ("6:00", "The attackers email a demand for payment within 48 hours."),
        ),
        (
            "How do you stop it from spreading? Who unplugs what?",
            "Is the plant control system separate from the office network? How do you know?",
            "Where are your backups, and when were they last tested?",
            "Who calls your insurance, CISA and the FBI? Who decides about the ransom demand?",
            "How do you bill customers and pay staff if systems are down for two weeks?",
        ),
        (
            "Infected computers are disconnected from the network, not turned off or wiped.",
            "The control system keeps running, by hand if needed.",
            "CISA, the FBI and the insurer are called the same day.",
            "Recovery uses offline backups.",
        ),
    ),
    Scenario(
        "vendor-account",
        "A vendor's account is used to log in at night",
        True,
        "Your integrator calls: their own company was hacked, and the attackers may have the passwords they use to "
        "connect to customer systems, including yours.",
        (
            ("0:00", "The integrator warns you about the breach at their company."),
            ("0:30", "You find a remote login to your system at 2 a.m. last night."),
            ("1:00", "Nobody can tell yet what was changed during that login."),
        ),
        (
            "How do you turn off the integrator's access right now?",
            "How do you check whether PLC programs or setpoints were changed?",
            "Which passwords do you change, and in what order?",
            "How will the integrator connect safely in the future?",
        ),
        (
            "Vendor access is disabled within the hour.",
            "Setpoints and PLC programs are compared with known good copies.",
            "Shared passwords are replaced with individual accounts and multi-factor authentication.",
        ),
    ),
)
SCENARIO_BY_ID = {s.id: s for s in SCENARIOS}


def available_scenarios(profile: dict) -> list[Scenario]:
    if profile.get("has_scada") == "no":
        return [s for s in SCENARIOS if not s.needs_scada]
    return list(SCENARIOS)


def suggested_scenario(profile: dict) -> Scenario:
    if profile.get("has_scada") == "no":
        return SCENARIO_BY_ID["ransomware-office"]
    if profile.get("remote_access") in ("yes", "unsure"):
        return SCENARIO_BY_ID["remote-takeover"]
    return SCENARIO_BY_ID["exposed-plc"]
