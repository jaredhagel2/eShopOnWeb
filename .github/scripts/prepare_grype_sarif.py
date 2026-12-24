"""Make Grype's SARIF readable in GitHub code scanning and SonarQube, and print a summary table."""
import json
import os
import re
import sys

MANIFEST = "Directory.Packages.props"


def find_manifest_line(manifest_lines, package_name):
	wanted = 'include="' + package_name.lower() + '"'
	for line_number, line in enumerate(manifest_lines, start=1):
		if wanted in line.lower():
			return line_number
	# Transitive packages have no line of their own.
	return 1


def main(sarif_path):
	with open(sarif_path, encoding="utf-8") as sarif_file:
		sarif = json.load(sarif_file)
	with open(MANIFEST, encoding="utf-8-sig") as manifest_file:
		manifest_lines = manifest_file.readlines()

	rows = []
	for run in sarif["runs"]:
		rules = {}
		for rule in run["tool"]["driver"].get("rules", []):
			rules[rule["id"]] = rule
			# SonarQube takes severity from the rule, not from the individual result.
			score = float(rule.get("properties", {}).get("security-severity", "0"))
			level = "error" if score >= 7.0 else "warning" if score >= 4.0 else "note"
			rule["defaultConfiguration"] = {"level": level}

		for result in run.get("results", []):
			message = result["message"]["text"]
			match = re.search(r"package: (\S+?),? version (\S+?),? ", message)
			package_name = match.group(1) if match else "unknown"
			version = match.group(2) if match else "unknown"
			line_number = find_manifest_line(manifest_lines, package_name)
			result["locations"] = [{
				"physicalLocation": {
					"artifactLocation": {"uri": MANIFEST},
					"region": {"startLine": line_number, "startColumn": 1, "endLine": line_number},
				}
			}]
			score = rules.get(result["ruleId"], {}).get("properties", {}).get("security-severity", "?")
			rows.append((score, package_name, version, result["ruleId"]))

	with open(sarif_path, "w", encoding="utf-8") as sarif_file:
		json.dump(sarif, sarif_file, indent=2)

	summary = ["## CVE report (Grype)", "", f"{len(rows)} findings", "", "| Severity score | Package | Version | Advisory |", "|---|---|---|---|"]
	for row in sorted(rows, reverse=True):
		summary.append("| " + " | ".join(row) + " |")
	print("\n".join(summary))
	with open(os.environ.get("GITHUB_STEP_SUMMARY", os.devnull), "a", encoding="utf-8") as summary_file:
		summary_file.write("\n".join(summary) + "\n")
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv[1]))
