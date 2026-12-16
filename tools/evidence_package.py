"""Build/check technical schemas from property definitions, without Windows access."""
import argparse
import copy
import hashlib
import json
from pathlib import Path


def load(path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON key")
            result[key] = value
        return result
    return json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def obj(properties, required=None):
    return {"type": "object", "properties": properties,
            "required": list(properties) if required is None else required,
            "additionalProperties": False}


def insert(schema, pointer, value):
    node = schema
    parts = pointer.strip("/").split("/")
    for part in parts[:-1]:
        node = node.setdefault("properties", {}).setdefault(part, obj({}, []))
    if parts[-1] in node.setdefault("properties", {}):
        raise ValueError("Two properties occupy the same JSON location")
    node["properties"][parts[-1]] = copy.deepcopy(value)


def generate(catalog):
    datasets = {}
    for name in sorted({p["datasetPointer"].split("/")[2] for p in catalog["properties"]}):
        values = obj({}, [])
        key = {"type": "string", "minLength": 1}
        for prop in catalog["properties"]:
            if prop["datasetPointer"] != f"/data/{name}/items":
                continue
            if prop["valuePointer"] == "/key":
                key = prop["valueSchema"]
            else:
                insert(values, prop["valuePointer"][len("/values"):], prop["valueSchema"])
        remainder = {}
        for field in catalog.get("legacyRemainder", []):
            if field["dataset"] == name:
                remainder.setdefault(field["sourceId"], obj({}, []))["properties"][field["nativeProperty"]] = field["valueSchema"]
        props = {
            "key": key, "values": values,
            "bindings": {"type": "object", "additionalProperties": {"$ref": "common.schema.json#/$defs/binding"}},
            "fieldStates": {"$ref": "common.schema.json#/$defs/fieldStates"},
            "sourceRef": {"type": "string", "minLength": 1},
            "fieldSources": {"type": "object", "additionalProperties": {"type": "string"}},
            "legacyRemainder": obj(remainder, []),
            "extensions": {"$ref": "common.schema.json#/$defs/extensions"},
        }
        required = ["key", "values", "bindings", "fieldStates"]
        if catalog["collectorId"] == "WindowsFirewall":
            props["entityId"] = {"type": "string", "pattern": "^[a-f0-9]{64}$"}
            required.append("entityId")
        item = obj(props, required)
        datasets[name] = {"allOf": [
            {"$ref": "common.schema.json#/$defs/dataset"},
            {"properties": {"items": {"type": "array", "items": item}}},
        ]}
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": catalog["collectorId"] + " generated technical contract",
        "allOf": [
            {"$ref": "common.schema.json#/$defs/envelope"},
            {"properties": {
                "collector": {"const": catalog["collectorId"]},
                "domain": {"const": catalog["domain"]},
                "contractRef": {"properties": {
                    "id": {"const": catalog["collectorId"]},
                    "version": {"const": catalog["contractVersion"]}}},
                "data": obj(datasets),
            }},
        ],
    }


def validate_definitions(root):
    metadata, sources = load(root / "metadata.json"), load(root / "sources.json")["sources"]
    catalogs = [load(p) for p in sorted((root / "catalogs").glob("*.json"))]
    seen, collectors = set(), set()
    for catalog in catalogs:
        if catalog["collectorId"] in collectors:
            raise ValueError("Duplicate collector")
        collectors.add(catalog["collectorId"])
        occupied = set()
        for prop in catalog["properties"]:
            validate_value_schema(prop['valueSchema'])
            if prop["id"] in seen:
                raise ValueError("Duplicate property ID")
            seen.add(prop["id"])
            location = (prop["datasetPointer"], prop["valuePointer"])
            if location in occupied:
                raise ValueError("Duplicate property path")
            occupied.add(location)
            if prop["collectorId"] != catalog["collectorId"]:
                raise ValueError("Collector/property mismatch")
            if not set(prop["topicRefs"]).issubset(catalog["topicRefs"]):
                raise ValueError("Unknown topic reference")
            if prop["normalizerRef"] not in metadata["normalizers"] or prop["compatibilityRef"] not in metadata["compatibilityProfiles"]:
                raise ValueError("Unknown metadata reference")
            if not set(prop["validationPlanRefs"]).issubset(metadata["validationPlans"]):
                raise ValueError("Unknown validation plan")
            for source in prop["sources"]:
                definition = sources[source["definitionId"]]
                if not set(source["nativeProperties"]).issubset(definition["nativeProperties"]):
                    raise ValueError("Unknown native property")
        for field in catalog.get("legacyRemainder", []):
            if (field["sourceId"], field["nativeProperty"]) in {
                (s["definitionId"], n) for p in catalog["properties"] for s in p["sources"] for n in s["nativeProperties"]
            }:
                raise ValueError("Remainder duplicates normalized observation")
    if not catalogs:
        raise ValueError("No catalogs")
    return catalogs


def validate_value_schema(schema):
    if isinstance(schema, bool):
        return
    if not isinstance(schema, dict):
        raise ValueError('Invalid value schema')
    if 'type' in schema:
        types = schema['type'] if isinstance(schema['type'], list) else [schema['type']]
        if not types or any(t not in ('null', 'boolean', 'object', 'array', 'number', 'integer', 'string') for t in types):
            raise ValueError('Invalid schema type')
    for key in ('properties', '$defs'):
        for child in schema.get(key, {}).values():
            validate_value_schema(child)
    for key in ('items', 'additionalProperties', 'propertyNames', 'not', 'if', 'then', 'else'):
        if key in schema:
            validate_value_schema(schema[key])
    for key in ('allOf', 'anyOf', 'oneOf'):
        for child in schema.get(key, []):
            validate_value_schema(child)


def check_refs(root, files):
    def walk(node, current):
        if isinstance(node, dict):
            if "$ref" in node:
                relative, _, fragment = node["$ref"].partition("#")
                if ":" in relative or "\\" in relative or ".." in relative:
                    raise ValueError("Nonlocal schema reference")
                target = current.parent / relative if relative else current
                value = load(target)
                for part in fragment.strip("/").split("/") if fragment else []:
                    value = value[part.replace("~1", "/").replace("~0", "~")]
            for child in node.values():
                walk(child, current)
        elif isinstance(node, list):
            for child in node:
                walk(child, current)
    for path in files:
        if path.suffix == ".json":
            walk(load(path), path)


def check(root, examples=True):
    catalogs = validate_definitions(root)
    if (root / 'COMPATIBILITY.generated.md').read_text(encoding='utf-8') != compatibility_document(root, catalogs):
        raise ValueError('Compatibility documentation drift')
    for catalog in catalogs:
        expected = generate(catalog)
        actual = load(root / "schemas" / (catalog["collectorId"] + ".schema.json"))
        if actual != expected:
            raise ValueError("Generated schema drift: " + catalog["collectorId"])
    release = load(root / "release.json")
    for name, expected in release["files"].items():
        path = (root / name).resolve()
        if not path.is_relative_to(root.resolve()) or path.is_symlink() or sha(path) != expected:
            raise ValueError("Package hash/path mismatch: " + name)
    check_refs(root, [root / p for p in release["files"]])
    if examples and (root / 'examples').exists():
        for path in (root / 'examples').glob('*.json'):
            example = load(path)
            ref = example.get('catalogRef', {})
            if ref != {'id': release['id'], 'version': release['version'], 'sha256': sha(root / 'release.json')}:
                raise ValueError('Example package reference mismatch: ' + path.name)
        manifest = load(root / 'examples/manifest.json')
        for entry in manifest['collectors']:
            if sha(root / 'examples' / entry['path']) != entry['sha256']:
                raise ValueError('Example evidence hash mismatch')
    return {"valid": True, "catalogs": len(catalogs), "properties": sum(len(c["properties"]) for c in catalogs),
            "packageFiles": len(release["files"]), "digest": sha(root / "release.json")}


def build(root, version):
    if (root / 'release.json').exists() and load(root / 'release.json').get('state') != 'DESIGN_NOT_ACTIVE':
        raise ValueError('Published packages are immutable; build a new package directory')
    catalogs = validate_definitions(root)
    for catalog in catalogs:
        write(root / "schemas" / (catalog["collectorId"] + ".schema.json"), generate(catalog))
    (root / 'COMPATIBILITY.generated.md').write_text(compatibility_document(root, catalogs), encoding='utf-8')
    paths = [root / "metadata.json", root / "sources.json", *sorted((root / "catalogs").glob("*.json")), *sorted((root / "schemas").glob("*.json"))]
    if (root / "legacy-layouts.json").exists():
        paths.append(root / "legacy-layouts.json")
    paths.append(root / 'COMPATIBILITY.generated.md')
    check_refs(root, paths)
    release = {"id": "winsec.technical-evidence", "version": version, "state": "DESIGN_NOT_ACTIVE",
               "files": {p.relative_to(root).as_posix(): sha(p) for p in paths}}
    staging = root / ".release.json.tmp"
    write(staging, release)
    staging.replace(root / "release.json")
    return check(root, examples=False)


def compatibility_document(root, catalogs):
    metadata = load(root / 'metadata.json')
    rows = ['# Compatibilidad generada desde las definiciones', '',
            'No editar: tools/evidence_package.py genera y verifica este documento.',
            'Un perfil documentado no equivale a validacion real en Windows.', '',
            '| Collector | Contrato | Perfil | Modulo requerido | Celdas Windows probadas |',
            '|---|---|---|---|---:|']
    for catalog in catalogs:
        profile = metadata['compatibilityProfiles'][catalog['compatibilityRef']]
        rows.append('| ' + ' | '.join([
            catalog['collectorId'], catalog['contractVersion'], catalog['compatibilityRef'],
            profile.get('requiredModule', 'UNKNOWN'), str(len(profile.get('windowsValidation', [])))]) + ' |')
    rows += ['', '## Condiciones de los perfiles', '']
    for name, profile in sorted(metadata['compatibilityProfiles'].items()):
        rows += ['### ' + name, '', '```json', json.dumps(profile, ensure_ascii=False, indent=2), '```', '']
    return '\n'.join(rows) + '\n'


def refresh_synthetic_references(root):
    release = load(root / 'release.json')
    manifest = load(root / 'examples/manifest.json')
    if release.get('state') != 'DESIGN_NOT_ACTIVE' or manifest.get('host') != 'SYNTHETIC_DESIGN_HOST':
        raise ValueError('Only the explicitly synthetic unpublished design examples may be refreshed')
    ref = {'id': release['id'], 'version': release['version'], 'sha256': sha(root / 'release.json')}
    for path in (root / 'examples').glob('*.json'):
        value = load(path)
        if value['runId'] != '00000000000000000000000000000001':
            raise ValueError('Not a synthetic design run')
        value['catalogRef'] = ref
        write(path, value)
    manifest = load(root / 'examples/manifest.json')
    for entry in manifest['collectors']:
        entry['sha256'] = sha(root / 'examples' / entry['path'])
    write(root / 'examples/manifest.json', manifest)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", type=Path, required=True)
    parser.add_argument("--build-version", help="Explicitly rebuild an unpublished design package; never touches baseline")
    parser.add_argument('--refresh-synthetic-references', action='store_true', help='Update references only in the guarded synthetic design examples, never snapshots')
    args = parser.parse_args()
    result = build(args.package, args.build_version) if args.build_version else check(args.package)
    if args.refresh_synthetic_references:
        refresh_synthetic_references(args.package)
        result = check(args.package)
    print(json.dumps(result, sort_keys=True))
