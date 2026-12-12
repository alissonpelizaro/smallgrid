"""The self-assessment, built on the EPA/CISA/FBI "Top Cyber Actions for Securing Water Systems".

Every question is phrased so that "Yes" is the safe answer. Each one carries the fix to show when the
answer is not "Yes", written for an operator without a security background.
"""

from __future__ import annotations

from dataclasses import dataclass

ANSWERS = {"yes": "Yes", "partly": "Partly", "no": "No", "unsure": "Not sure"}


@dataclass(frozen=True)
class Question:
    id: str
    text: str
    fix: str
    effort: str  # rough cost and time, so small utilities can plan
    min_population: int = 0  # only ask systems at least this large


@dataclass(frozen=True)
class Action:
    number: int
    title: str
    why: str
    questions: tuple[Question, ...]

    def applicable(self, profile: dict) -> tuple[Question, ...]:
        population = int(profile.get("population") or 0)
        return tuple(q for q in self.questions if population >= q.min_population)


ACTIONS: tuple[Action, ...] = (
    Action(
        1,
        "Reduce exposure to the public-facing internet",
        "Attackers scan the whole internet every day for control systems they can reach. If your HMI, PLC or "
        "remote access can be reached from the internet, it can be found and attacked within hours.",
        (
            Question(
                "exposure-direct",
                "Is your control system kept off the internet, with no direct connection from outside to the HMI, "
                "PLCs or SCADA computer?",
                "Run the exposure check in this tool from a computer at the plant. Ask your IT provider or "
                "integrator to close any direct internet access to control equipment and put it behind a firewall.",
                "Free to low cost · a few hours with your IT provider or integrator",
            ),
            Question(
                "exposure-vpn",
                "When vendors or staff connect remotely, do they use a VPN with multi-factor authentication (a code "
                "from a phone app or a text message, not just a password)?",
                "Remove remote control tools such as TeamViewer or AnyDesk from control computers. Use a VPN with "
                "multi-factor authentication instead.",
                "Low cost · one day with your integrator",
            ),
            Question(
                "exposure-off",
                "Is remote access turned off when nobody needs it?",
                "Ask your integrator to turn remote access on only for scheduled work and off again afterwards.",
                "Free · a process change",
            ),
        ),
    ),
    Action(
        2,
        "Conduct regular cybersecurity assessments",
        "You cannot fix what you have not looked at. A yearly check shows what changed and what is still open.",
        (
            Question(
                "assess-yearly",
                "Do you repeat a cybersecurity check like this one at least once a year?",
                "Put a yearly reminder in your calendar to repeat this check. CISA and EPA also offer free "
                "assessments for water systems.",
                "Free · about 30 minutes a year",
            ),
            Question(
                "assess-hygiene",
                "Are you signed up for CISA's free weekly vulnerability scanning (Cyber Hygiene)?",
                "Email vulnerability@cisa.dhs.gov with the subject \"Requesting Cyber Hygiene Services\". CISA will "
                "scan your internet-facing addresses every week and send you a report.",
                "Free · one email",
            ),
            Question(
                "assess-rra",
                "Is the cybersecurity part of your Risk and Resilience Assessment (America's Water Infrastructure "
                "Act) up to date?",
                "Community water systems serving more than 3,300 people must review their Risk and Resilience "
                "Assessment and recertify it every five years. Use the board report from this tool as input for "
                "its cybersecurity section.",
                "Free · part of your existing review",
                min_population=3301,
            ),
        ),
    ),
    Action(
        3,
        "Change default passwords immediately",
        "Many devices ship with the same password for every customer, printed in the manual. In 2023, attackers "
        "took over water utility PLCs that still used their factory password.",
        (
            Question(
                "pw-default",
                "Have the factory default passwords been changed on every PLC, HMI, router, modem and remote access "
                "tool?",
                "List every device with a login. Change each default password to a long, unique one and keep the "
                "list in a safe place. Ask your integrator to help with PLCs.",
                "Free · a few hours",
            ),
            Question(
                "pw-individual",
                "Does each person have their own login, instead of a shared one?",
                "Create individual accounts so you know who did what, and remove access when someone leaves.",
                "Free · a few hours",
            ),
            Question(
                "pw-mfa",
                "Is multi-factor authentication turned on for email and remote access?",
                "Turn on multi-factor authentication for email first. It stops most account takeovers.",
                "Usually free · under an hour per person",
            ),
        ),
    ),
    Action(
        4,
        "Conduct an inventory of OT and IT assets",
        "You can only protect what you know you have. An inventory tells you what to update, what is exposed and "
        "what to check after an incident.",
        (
            Question(
                "inv-ot",
                "Do you have a current list of your control equipment (PLCs, HMIs, radios, modems) with make, model "
                "and firmware version?",
                "Walk the plant and write down each device: what it is, where it is, its network address and its "
                "firmware version. The SmallGrid sensor can build this list automatically.",
                "Free · one or two days",
            ),
            Question(
                "inv-it",
                "Do you have a list of office computers and who looks after them?",
                "List every computer, laptop and server, who uses it and who updates it.",
                "Free · a few hours",
            ),
            Question(
                "inv-map",
                "Do you have a simple drawing of how the office network, the control network and the internet "
                "connect?",
                "Ask your integrator or IT provider for a one-page drawing. Keep a printed copy with your emergency "
                "plan.",
                "Free to low cost · a few hours",
            ),
        ),
    ),
    Action(
        5,
        "Develop and exercise incident response and recovery plans",
        "In a cyberattack, the first hour matters. A written plan tells everyone who to call and how to keep water "
        "flowing while computers are down.",
        (
            Question(
                "ir-plan",
                "Do you have a written cyber incident response plan, with phone numbers, that staff can find "
                "without a computer?",
                "Fill in the contacts in this tool, print the incident response plan and keep copies at the plant "
                "and in the office.",
                "Free · about an hour",
            ),
            Question(
                "ir-manual",
                "Can you run the plant by hand (manual operations) if the control system stops working?",
                "Write down the manual operating steps for each process, with the staff who can do them, and "
                "practice them.",
                "Free · a few days of staff time",
            ),
            Question(
                "ir-exercise",
                "Have you practiced the plan, for example with a tabletop exercise, in the last 12 months?",
                "Run the one-hour tabletop exercise in this tool with your operators and manager.",
                "Free · one hour",
            ),
        ),
    ),
    Action(
        6,
        "Back up OT and IT systems",
        "Ransomware locks your files and asks for money. A recent backup kept off the network lets you recover "
        "without paying.",
        (
            Question(
                "bk-ot",
                "Do you have copies of your PLC programs, HMI project files and device settings?",
                "Ask your integrator for a copy of every PLC program and HMI project. Keep it offline and update it "
                "after every change.",
                "Free · ask your integrator",
            ),
            Question(
                "bk-offline",
                "Are backups of office systems (billing, email, files) kept offline or somewhere ransomware cannot "
                "reach?",
                "Keep at least one backup disconnected from the network, for example a drive that is unplugged after "
                "each backup, or a cloud backup that cannot be deleted from your computers.",
                "Low cost · a few hours to set up",
            ),
            Question(
                "bk-test",
                "Have you tested restoring from a backup in the last 12 months?",
                "A backup you have never restored may not work. Restore one file, and one PLC program on a spare "
                "device, to prove it.",
                "Free · a few hours",
            ),
        ),
    ),
    Action(
        7,
        "Reduce exposure to vulnerabilities",
        "Attackers mostly use known weaknesses that already have fixes. Updating software and firmware closes those "
        "doors.",
        (
            Question(
                "vuln-it",
                "Are office computers, the router and the firewall updated at least monthly?",
                "Turn on automatic updates for Windows and other software. Ask your IT provider to keep the router "
                "and firewall up to date.",
                "Free · ongoing",
            ),
            Question(
                "vuln-ot",
                "Do you have a plan with your integrator to apply security updates to HMIs and PLCs?",
                "Ask your integrator which updates exist for your control equipment and schedule them during "
                "planned maintenance.",
                "Low cost · part of maintenance",
            ),
            Question(
                "vuln-av",
                "Is antivirus or endpoint protection running on HMI and office computers?",
                "Use the protection your integrator approves for HMI computers. On office computers, Microsoft "
                "Defender is built into Windows: make sure it is on.",
                "Free to low cost · under an hour",
            ),
        ),
    ),
    Action(
        8,
        "Conduct cybersecurity awareness training",
        "Most attacks start with an email or a phone call. Staff who know the warning signs stop many attacks "
        "early.",
        (
            Question(
                "train-staff",
                "Has everyone with a computer login had basic cybersecurity training in the last 12 months?",
                "Even a 30-minute session on spotting phishing emails helps. Free material is available from CISA "
                "(cisa.gov/secure-our-world) and many state rural water associations.",
                "Free · 30 to 60 minutes per person",
            ),
            Question(
                "train-report",
                "Do staff know who to call if something looks wrong on a computer or on the HMI?",
                "Print the emergency contact card from this tool and put it next to the HMI and the office phone.",
                "Free · 10 minutes",
            ),
        ),
    ),
)

ACTION_BY_NUMBER = {a.number: a for a in ACTIONS}
# Order of urgency when choosing what to fix first: exposure, passwords, plans, backups, then the rest.
PRIORITY = (1, 3, 5, 6, 7, 4, 2, 8)


def action_status(action: Action, profile: dict, answers: dict) -> str:
    """done | partial | todo | unanswered"""
    given = [answers.get(q.id) for q in action.applicable(profile)]
    if not any(given):
        return "unanswered"
    if all(a == "yes" for a in given):
        return "done"
    if any(a in ("yes", "partly") for a in given):
        return "partial"
    return "todo"


def progress(profile: dict, answers: dict) -> tuple[int, int]:
    questions = [q for a in ACTIONS for q in a.applicable(profile)]
    return sum(1 for q in questions if answers.get(q.id)), len(questions)


def priorities(profile: dict, answers: dict, limit: int = 3) -> list[tuple[Action, Question, str]]:
    """The first questions to work on: 'No' before 'Not sure' before 'Partly', most urgent actions first."""
    rank = {"no": 0, "unsure": 1, "partly": 2}
    items = [
        (rank[answers[q.id]], PRIORITY.index(a.number), a, q, answers[q.id])
        for a in ACTIONS
        for q in a.applicable(profile)
        if answers.get(q.id) in rank
    ]
    items.sort(key=lambda i: (i[0], i[1]))
    return [(a, q, ans) for _, _, a, q, ans in items[:limit]]


STATES = (
    "AL AK AZ AR CA CO CT DE DC FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ NM NY NC ND "
    "OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY AS GU MP PR VI"
).split()
SYSTEM_TYPES = {"drinking": "Drinking water", "wastewater": "Wastewater", "both": "Both"}
YES_NO = {"yes": "Yes", "no": "No", "unsure": "Not sure"}
MANUAL_HOURS = {
    "lt8": "Less than 8 hours",
    "8to24": "8 to 24 hours",
    "1to3d": "1 to 3 days",
    "gt3d": "More than 3 days",
    "unsure": "Not sure",
}
