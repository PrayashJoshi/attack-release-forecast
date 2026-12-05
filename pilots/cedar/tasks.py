"""The three gold-reference cases used in the Cedar pilot.

Selection rule (fixed before any model call): over the 200 cases of the gold-reference dataset in the AutoCedar
repository (commit a0cf180977d799cf943514b67ffc260fc579b9a5), rank by number of actions in the schema (descending),
then number of entity types (descending), then number of `&&` in the gold policy (descending), then case id;
keep at most one case per domain; take the first three.
"""
TASKS = ["case-295", "case-104", "case-299"]  # inpatient_records, lab_result_release, contract_lifecycle
