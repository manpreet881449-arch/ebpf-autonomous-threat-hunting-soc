# Initial architecture proposal

```text
Linux test host
   |
Tetragon / Falco (M1)
   |
Kafka or agreed ingestion path (M1 + M4)
   |
Normalization / event integration (M4)
   |
Detection & correlation engine (M2)
   |
Alert stream ---> Dashboard (M4)
   |
SOAR workflow (M3)
   |
Response status / forensic evidence ---> Dashboard (M4)
```

Confirm transport, payload fields, dashboard platform, and component interfaces with the team before implementation.
