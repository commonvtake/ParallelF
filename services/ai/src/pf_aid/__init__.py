"""pf-aid: the ParallelF AI Investigator service.

An investigation reads verified telemetry through bounded, read-only tools,
produces a report whose every claim cites the evidence it rests on, and is
checked by a deterministic citation validator before an analyst sees it as
validated. Nothing pf-aid can call changes anything.
"""

SERVICE_NAME = "pf-aid"
