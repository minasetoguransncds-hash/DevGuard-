
import streamlit as st
import ast
import json
from datetime import datetime

st.set_page_config(
    page_title="DevGuard - Code Health Checker",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ DevGuard")
st.subheader("Smart Code Health Checker")

st.write(
    "Check your code for errors, bugs, security risks "
    "and code quality problems."
)

st.info(
    "DevGuard analyzes Python source code without executing it."
)

# --------------------------------
# CODE ANALYZER
# --------------------------------

def analyze(source):

    findings = []

    def add_issue(line, category, severity, problem, fix):
        findings.append({
            "line": line or 1,
            "category": category,
            "severity": severity,
            "problem": problem,
            "fix": fix
        })

    # Syntax analysis
    try:
        tree = ast.parse(source)
    except SyntaxError as error:
        add_issue(
            error.lineno,
            "Syntax Error",
            "Critical",
            error.msg,
            "Check indentation, brackets, colons and Python syntax."
        )
        return findings

    # Analyze every node
    for node in ast.walk(tree):

        # Division by zero
        if isinstance(node, ast.BinOp):
            if isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod)):
                if isinstance(node.right, ast.Constant):
                    if node.right.value == 0:
                        add_issue(
                            node.lineno,
                            "Runtime Bug",
                            "Critical",
                            "Division by zero detected.",
                            "Check the denominator before performing division."
                        )

        # Dangerous functions
        if isinstance(node, ast.Call):

            if isinstance(node.func, ast.Name):
                if node.func.id in ("eval", "exec"):
                    add_issue(
                        node.lineno,
                        "Security Risk",
                        "High",
                        f"Use of {node.func.id}() can execute dynamic code.",
                        "Avoid executing untrusted strings as Python code."
                    )

            # Shell execution
            for arg in node.keywords:
                if arg.arg == "shell":
                    if isinstance(arg.value, ast.Constant):
                        if arg.value.value is True:
                            add_issue(
                                node.lineno,
                                "Security Risk",
                                "High",
                                "shell=True can create command injection risks.",
                                "Avoid shell=True and validate external inputs."
                            )

        # Mutable default arguments
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            defaults = node.args.defaults + [
                d for d in node.args.kw_defaults if d is not None
            ]

            for default in defaults:
                if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                    add_issue(
                        node.lineno,
                        "Logic Warning",
                        "Medium",
                        "Mutable default argument detected.",
                        "Use None as the default and create a new object inside the function."
                    )

        # Bare except
        if isinstance(node, ast.ExceptHandler):
            if node.type is None:
                add_issue(
                    node.lineno,
                    "Code Quality",
                    "Medium",
                    "Bare except catches almost every exception.",
                    "Catch specific exceptions instead."
                )

        # Assert warning
        if isinstance(node, ast.Assert):
            add_issue(
                node.lineno,
                "Reliability Warning",
                "Low",
                "Assertions can be disabled when Python runs with optimization.",
                "Use explicit validation for important program checks."
            )

        # Empty function
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if (
                len(node.body) == 1
                and isinstance(node.body[0], ast.Pass)
            ):
                add_issue(
                    node.lineno,
                    "Incomplete Code",
                    "Low",
                    f"Function '{node.name}' contains only pass.",
                    "Implement the function or remove it if unnecessary."
                )

    # TODO and FIXME comments
    for number, line in enumerate(source.splitlines(), 1):
        if "TODO" in line or "FIXME" in line:
            add_issue(
                number,
                "Incomplete Code",
                "Low",
                "An unfinished task comment was found.",
                "Review and complete the marked task."
            )

    # Remove duplicate findings
    unique = {}
    for item in findings:
        key = (
            item["line"],
            item["category"],
            item["problem"]
        )
        unique[key] = item

    return list(unique.values())


# --------------------------------
# USER INTERFACE
# --------------------------------

st.divider()

uploaded = st.file_uploader(
    "Upload a Python file",
    type=["py"]
)

example = '''def calculate_average(numbers):
    total = sum(numbers)
    average = total / 0
    return average

print(calculate_average([80, 90, 70]))
'''

if uploaded:
    code = uploaded.getvalue().decode(
        "utf-8", errors="replace"
    )
else:
    code = example

source = st.text_area(
    "Paste your Python source code:",
    value=code,
    height=350
)

# --------------------------------
# ANALYSIS
# --------------------------------

if st.button("Analyze Code", type="primary"):

    if not source.strip():
        st.warning("Please enter some Python code.")

    else:
        results = analyze(source)

        st.divider()
        st.header("Analysis Report")

        critical = sum(
            x["severity"] == "Critical" for x in results
        )
        high = sum(
            x["severity"] == "High" for x in results
        )
        medium = sum(
            x["severity"] == "Medium" for x in results
        )
        low = sum(
            x["severity"] == "Low" for x in results
        )

        c1, c2, c3, c4 = st.columns(4)

        c1.metric("Critical", critical)
        c2.metric("High", high)
        c3.metric("Medium", medium)
        c4.metric("Low", low)

        if not results:
            st.success(
                "No issues were detected by the current checks."
            )
            st.info(
                "This does not prove that your code is bug-free."
            )

        for index, issue in enumerate(results, 1):

            with st.expander(
                f"{index}. {issue['category']} - "
                f"{issue['severity']} (Line {issue['line']})",
                expanded=True
            ):

                st.write("**Problem:**")
                st.write(issue["problem"])

                st.write("**Suggested Solution:**")
                st.write(issue["fix"])

        report = {
            "project": "DevGuard",
            "generated_at": datetime.now().isoformat(),
            "total_issues": len(results),
            "issues": results
        }

        st.download_button(
            "Download JSON Report",
            data=json.dumps(
                report,
                indent=4
            ),
            file_name="devguard_report.json",
            mime="application/json"
        )

st.divider()

st.markdown(
    "**DevGuard** | Independent Python Code Analysis Project"
)
