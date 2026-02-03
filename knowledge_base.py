import yaml

class KnowledgeBase:
    def __init__(self, rule_file):
        with open(rule_file, "r", encoding="utf-8") as f:
            self.rules = yaml.safe_load(f)
    def get_rules(self):
        return self.rules
