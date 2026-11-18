# PatchSentinel report

- Repository: Flask-AppBuilder
- Fix commit: 0379d552fa3a4d7cd63592d5738af9a4eabf4cb6
- Verdict: **Possible missed sites: review needed**
- Detector: rule-based, confidence review
- Fix spec: fix-derived | self._get_attr() added by the fix
- Checks: rule_valid=PASS, matches_before_fix=PASS, silent_after_fix=PASS, survives_mutation=PASS

## Findings

| # | Type | Location | Function | Near fix | Code kind | Code |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | Missed site (0379d55) | flask_appbuilder/models/mongoengine/interface.py:55 | MongoEngineInterface.query | same file | application code | `objs = objs.order_by('-{0}'.format(order_column))` |
| 2 | Missed site (0379d55) | flask_appbuilder/models/mongoengine/interface.py:57 | MongoEngineInterface.query | same file | application code | `objs = objs.order_by('+{0}'.format(order_column))` |
| 3 | Missed site (0379d55) | flask_appbuilder/models/generic/interface.py:28 | GenericInterface.query | same package | application code | `query = query.order_by(order_column + ' ' + order_direction)` |

These are candidates for a person to check, not confirmed vulnerabilities.
