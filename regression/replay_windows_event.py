#!/usr/bin/env python3
"""Replay saved Windows events through the Wazuh manager's real Windows decoder.

wazuh-logtest cannot test Windows eventchannel rules: it decodes a pasted event with the
generic JSON decoder, so rule 60000 (and every Windows rule under it) never matches.
This script sends the event to the manager's own analysis queue in the same format the
Windows agent uses, so it goes through the windows_eventchannel decoder and the whole
ruleset exactly as a live event would. The resulting alert appears in
/var/ossec/logs/alerts/alerts.json under the manager's own agent (ID 000).

Input: one or more XML files, each holding one or more <Event> elements. You can save a
real event from Event Viewer (Details tab, XML View, copy) or use the samples in this folder.

Run on the Wazuh manager, as root, with Wazuh's bundled Python:
    sudo /var/ossec/framework/python/bin/python3 replay_windows_event.py samples/*.xml
"""
import json
import re
import socket
import sys

QUEUE = "/var/ossec/queue/sockets/queue"   # analysisd's input socket
WIN_EVT_MQ = "f"                            # queue type the agent uses for eventchannel events
EVENT_RE = re.compile(r"<Event[\s>].*?</Event>", re.S)


def main(paths):
    if not paths:
        print(__doc__)
        return 2
    sent = 0
    for path in paths:
        with open(path, encoding="utf-8-sig") as f:
            text = f.read()
        events = EVENT_RE.findall(text)
        if not events:
            print(f"{path}: no <Event> element found, skipped")
            continue
        for xml in events:
            payload = json.dumps({"Message": "Replayed by replay_windows_event.py", "Event": xml})
            msg = f"{WIN_EVT_MQ}:EventChannel:{payload}".encode("utf-8")
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
                s.connect(QUEUE)
                s.send(msg)
            sent += 1
        print(f"{path}: sent {len(events)} event(s)")
    print(f"Done, {sent} event(s) sent. Check: sudo tail -n 20 /var/ossec/logs/alerts/alerts.log")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
