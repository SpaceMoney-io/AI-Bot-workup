---
name: medical-billing
description: Look up a small public-domain ICD-10-CM subset. CPT is not bundled.
---

Call `icd10_lookup` with a code or a few words. Tell the owner this is a short subset of ICD-10-CM for orientation, not a claim and not medical advice.

Do not invent CPT or HCPCS codes. Those lists are not shipped here. If the owner has a licensed file, they can place it in the workspace and ask you to read it with `file_read`.

Never put patient names, member IDs, or vault secrets into memory.
