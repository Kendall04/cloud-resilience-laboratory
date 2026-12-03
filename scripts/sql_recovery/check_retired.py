"""Read the exact DEV SQL authority before retiring declarative dependencies."""

import argparse
import json
import re
import subprocess


def retired(responses):
    lifecycle, primary = (entry.get("Item") for entry in responses)
    if not lifecycle or lifecycle["writer_key"]["S"] != "sql-lifecycle" or lifecycle["schema_version"]["N"] != "1":
        return False
    record = json.loads(lifecycle["state"]["S"])
    if (lifecycle["status"]["S"] != "retired" or record["status"] != "retired" or
            record["query"]["operation"] != "retireWriter" or record["pending"] is not False or
            record["cursor"] != len(record["plan"])):
        return False
    if not primary:
        return True
    state = json.loads(primary["state"]["S"])
    return (primary["writer_key"]["S"] == "sql-primary" and primary["schema_version"]["N"] == "2" and
            state["lifecycle"] == "retired" and state["pending"] is None and state["lease"] is None and
            state["pending_dispatch_id"] is None and state["replacement"] is None)


def verify(account, region, *, allow_missing=False):
    if not re.fullmatch(r"[0-9]{12}", account) or not re.fullmatch(r"[a-z]{2}(?:-[a-z]+)+-[0-9]", region):
        raise ValueError("Invalid AWS scope")
    table = f"arn:aws:dynamodb:{region}:{account}:table/demo-dev-data-sql-writer-authority"
    entries = [{"Get": {"TableName": table, "Key": {"writer_key": {"S": key}}}}
               for key in ("sql-lifecycle", "sql-primary")]
    def call(operation, *arguments):
        return subprocess.run(["aws", "dynamodb", operation, "--region", region, "--output", "json",
                               "--no-cli-pager", "--cli-connect-timeout", "5", "--cli-read-timeout", "10", *arguments],
                              capture_output=True, text=True, check=False, timeout=35)

    if allow_missing:
        probe = call("describe-table", "--table-name", table)
        if probe.returncode and "An error occurred (ResourceNotFoundException) when calling the DescribeTable operation" in probe.stderr:
            return
        if probe.returncode or json.loads(probe.stdout)["Table"]["TableArn"] != table:
            raise ValueError("SQL authority table unverified")
    reply = call("transact-get-items", "--transact-items", json.dumps(entries, separators=(",", ":")))
    if reply.returncode != 0:
        raise ValueError("SQL retirement read failed")
    if not retired(json.loads(reply.stdout)["Responses"]):
        raise ValueError("SQL retirement unconfirmed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--account", required=True)
    parser.add_argument("--region", required=True)
    parser.add_argument("--allow-missing-table", action="store_true")
    args = parser.parse_args()
    try:
        verify(args.account, args.region, allow_missing=args.allow_missing_table)
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        parser.exit(1, "SQL runtime retirement unconfirmed. Preserve the writer authority and coordinator.\n")
    print("DEV SQL runtime retirement barrier verified.")


if __name__ == "__main__":
    main()
