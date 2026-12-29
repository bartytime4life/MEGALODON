# Official definitions the export tests check against

| File | From | Kept as |
| --- | --- | --- |
| `bom-1.7.schema.json`, `spdx.schema.json`, `jsf-0.82.schema.json`, `cryptography-defs.schema.json` | [CycloneDX specification](https://github.com/CycloneDX/specification/tree/1.7/schema), tag 1.7, Apache-2.0 | Unmodified |
| `siem-field-definitions.json`, `ecs` | [Elastic Common Schema](https://github.com/elastic/ecs/tree/v9.5.0), `generated/ecs/ecs_flat.yml`, tag v9.5.0, Apache-2.0 | The fields MEGALODON writes, with their type and allowed values |
| `siem-field-definitions.json`, `ocsf` | [OCSF schema](https://github.com/ocsf/ocsf-schema/tree/v1.9.0), tag v1.9.0, Apache-2.0 | Every attribute of the Network Activity class and of the four objects MEGALODON writes, with its type and requirement. Profiles are left out |

`tests/test_siem_command.py` and `tests/test_package_inventory.py` read them. They are not in the installed package.
