from flask import Flask, render_template, request
from knowledge_base import KnowledgeBase
from agent import CybersecAgent

app = Flask(__name__)

knowledge_base = KnowledgeBase("threat_rules.yaml")
agent = CybersecAgent(knowledge_base.get_rules())

@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    inputs = {}
    if request.method == "POST":
        try:
            # Gather and normalize input
            inputs = {
                "event_type": request.form.get("event_type", ""),
                "count": int(request.form.get("count", 0)),
                "source_ip": request.form.get("source_ip", ""),
                "file_ext": request.form.get("file_ext", ""),
                "from_untrusted_source": bool(request.form.get("from_untrusted_source")),
                "time": request.form.get("time", ""),
                "location": request.form.get("location", ""),
                "user_location": request.form.get("user_location", "")
            }
            # Remove empty fields
            event = {k: v for k, v in inputs.items() if v not in [None, "", 0, False]}
            result = agent.evaluate(event)
        except Exception as e:
            result = {"risk": "Error", "reason": str(e)}
    return render_template("index.html", result=result, inp=inputs)

if __name__ == "__main__":
    app.run(debug=True)
