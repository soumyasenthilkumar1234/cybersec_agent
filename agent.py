from datetime import datetime

class CybersecAgent:
    def __init__(self, rules):
        self.rules = rules
        self.blacklist = {"192.168.1.17", "10.0.0.99"}

    @staticmethod
    def within_time_range(time: str, range_str: str) -> bool:
        start, end = range_str.split("-")
        fmt = "%H:%M"
        t = datetime.strptime(time, fmt).time()
        s = datetime.strptime(start, fmt).time()
        e = datetime.strptime(end, fmt).time()
        return s <= t <= e

    def evaluate(self, event: dict) -> dict:
        for rule_container in self.rules:
            rule = rule_container["rule"]
            conditions = rule["if"]
            triggered = True

            for cond in conditions:
                if cond == "source_ip in blacklist":
                    if event.get("source_ip") not in self.blacklist:
                        triggered = False
                        break
                elif cond.startswith("event_type == "):
                    cond_type = cond.split("==")[1].strip().strip('"')
                    if event.get("event_type") != cond_type:
                        triggered = False
                        break
                elif cond.startswith("count >="):
                    count = int(cond.split(">=")[1].strip())
                    if event.get("count", 0) < count:
                        triggered = False
                        break
                elif cond.startswith("file_ext in"):
                    allowed_exts = eval(cond.split("in")[1].strip())
                    if event.get("file_ext") not in allowed_exts:
                        triggered = False
                        break
                elif cond == "from_untrusted_source == true":
                    if not event.get("from_untrusted_source", False):
                        triggered = False
                        break
                elif cond.startswith("time in"):
                    times = eval(cond.split("in")[1].strip())
                    found = any(self.within_time_range(event.get("time", ""), rng) for rng in times)
                    if not found:
                        triggered = False
                        break
                elif cond.startswith("location !="):
                    expected = cond.split("!=")[1].strip()
                    if event.get("location") == event.get(expected, ""):
                        triggered = False
                        break

            if triggered:
                action = rule["then"]
                return {k: v for d in action for k, v in d.items()}

        return {"risk": "Low", "reason": "No threat detected by rules."}
