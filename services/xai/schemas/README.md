# Contract schemas

JSON Schema draft 2020-12 contracts used by the POC:

- `stix-rule-alert.schema.json` — mmt-probe STIX 2.1 rule-alert bundle input on `secanod.int.rule-alerts`.
- `detection-o5-o7.schema.json` — LLM Detection Engine detection input on `secanod.int.detections` (`AnomalyClassified`, `AptCampaignDetected`, `IncidentPredicted`).
- `xai-report-o3.schema.json` — XAI report output on `secanod.int.xai` / `<UC>.SECANOD.xai`.
- `secopstwin-events-o2.schema.json` — O2 envelope event types reserved for SecOpsTwin (`NetworkAnomalyDetected`, `AssetObserved`, `CommunicationObserved`). O2 production is MVP scope.
- `envelope.schema.json` — common envelope shape.

These are the XAI Module's copy of the sibling contracts; they still require review/freeze with the sibling repository owners.
