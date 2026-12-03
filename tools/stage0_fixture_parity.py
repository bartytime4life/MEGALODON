#!/usr/bin/env python3
"""Compare the scoped Stage 0 fixture suite with an isolated installed wheel."""

from __future__ import annotations

from importlib import metadata
import json
import os
from pathlib import Path, PurePosixPath
import re
import site
import sys
from xml.etree import ElementTree

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))
import stage0_ci_receipt as ci
import stage0_package_parity as package

DENIAL = 'STAGE0_FIXTURE_PARITY_INVALID'
MANIFEST = 'stage0-fixture-inputs.json'
MAX_INPUT_BYTES = 32 * 1024 * 1024
MAX_INPUT_FILES = 2048
MODULES = (
    'tests/test_qwen_zero_effect.py', 'tests/test_qwen_runtime_gate.py',
    'tests/test_stage0_boundary.py', 'tests/test_stage0_confinement.py',
    'tests/test_stage0_serialization.py', 'tests/test_stage0_installer.py',
    'tests/test_stage0_hud_maintenance.py', 'tests/test_stage0_host_maintenance.py',
    'tests/test_tshark_stage0_entry.py', 'tests/test_stage0_ci_receipt.py',
    'tests/test_model_choices.py', 'tests/test_ollama_model_test.py',
    'tests/test_model_artifact.py', 'tests/test_model_lifecycle.py',
    'tests/test_ai_doctor_consent.py', 'tests/test_ai_control.py',
    'tests/test_dashboard_ai_control.py', 'tests/test_qwen_advisory.py',
    'tests/test_anomaly_advisory.py', 'tests/test_local_model_binding.py',
    'tests/test_local_model_readiness.py', 'tests/test_model_selection.py',
    'tests/test_model_evaluation_manifest.py', 'tests/test_model_evaluation.py',
    'tests/test_qwen_evaluation_input.py', 'tests/test_qwen_offline_corpus.py',
)
INPUT_NAMES = {
    'binding': 'qwen-unbound-binding.json', 'readiness': 'qwen-unbound-readiness.json',
    'boundary': 'stage0-entry-boundary.json', 'junit': 'stage0-scoped-tests.xml',
}


def require(condition):
    if not condition:
        raise ValueError(DENIAL)


def same(left, right):
    return package.canonical(left) == package.canonical(right)


def read_json(path):
    return ci._json(package.read_bounded(path, ci.MAX_BYTES))


def write_json(path, value):
    with path.open('xb') as stream:
        stream.write(package.canonical(value) + b'\n')


def safe_relative(name):
    require(type(name) is str and 0 < len(name) <= 240 and '\\' not in name)
    path = PurePosixPath(name)
    require(not path.is_absolute() and '..' not in path.parts and name == path.as_posix())
    require(name != '.' and all(ord(char) >= 32 for char in name))
    return path


def file_record(path):
    require(path.is_file() and not path.is_symlink())
    raw = package.read_bounded(path)
    return {'sha256': package.digest(raw), 'bytes': len(raw),
            'executable': bool(path.stat().st_mode & 0o111)}


def source_inputs(checkout):
    raw = package.command(['git', 'ls-files', '-z'], checkout, limit=256 * 1024)
    names = raw.decode().split('\0')
    require(names[-1] == '' and len(names[:-1]) == len(set(names[:-1])))
    files, total = {}, 0
    for name in names[:-1]:
        safe_relative(name)
        require(name != MANIFEST and not name.startswith('.git/'))
        if name.startswith('megalodon/'):
            continue
        record = file_record(checkout / name)
        total += record['bytes']
        files[name] = record
        require(len(files) <= MAX_INPUT_FILES and total <= MAX_INPUT_BYTES)
    require(set(MODULES) <= set(files))
    return files


def runtime():
    return {'python': list(sys.version_info[:3]), 'implementation': sys.implementation.name}


def source_package(checkout):
    files, size = package.package_files(checkout / 'megalodon')
    tracked = package.command(['git', 'ls-files', '-z', '--', 'megalodon'], checkout,
                              limit=256 * 1024).decode().split('\0')
    require(tracked[-1] == '' and len(tracked[:-1]) == len(files))
    require(set(tracked[:-1]) == {'megalodon/' + name for name in files})
    return files, size


def prepare(checkout, commit, tree, wheel, destination):
    checkout = checkout.resolve(strict=True)
    destination = destination.absolute()
    require(not destination.exists() and not destination.is_symlink())
    require(not destination.resolve().is_relative_to(checkout))
    source = package.source_identity(checkout, commit, tree)
    files = source_inputs(checkout)
    production, size = source_package(checkout)
    wheel_raw = package.read_bounded(wheel, package.MAX_PACKAGE)
    require(package.wheel_files(wheel_raw) == production)
    manifest = {'schema': 'megalodon-stage0-fixture-inputs-v1', 'source': source,
                'runtime': runtime(), 'modules': list(MODULES), 'files': files,
                'package': {'file_map_sha256': package.digest(package.canonical(production)),
                            'file_count': len(production), 'size_bytes': size},
                'wheel_sha256': package.digest(wheel_raw)}
    destination.mkdir(mode=0o700)
    for name, record in files.items():
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open('xb') as stream:
            stream.write(package.read_bounded(checkout / name))
        target.chmod(0o755 if record['executable'] else 0o644)
        require(same(file_record(target), record))
    require(not (destination / 'megalodon').exists())
    require(same(source_inputs(checkout), files))
    require(package.source_identity(checkout, commit, tree) == source)
    write_json(destination / MANIFEST, manifest)
    return manifest


def verify_bundle(bundle):
    require(bundle.is_dir() and not bundle.is_symlink())
    manifest = read_json(bundle / MANIFEST)
    require(set(manifest) == {'schema', 'source', 'runtime', 'modules', 'files', 'package', 'wheel_sha256'})
    require(manifest['schema'] == 'megalodon-stage0-fixture-inputs-v1')
    require(manifest['modules'] == list(MODULES))
    source = manifest['source']
    require(type(source) is dict and set(source) == {'commit', 'tree', 'working_tree_dirty'})
    require(source['working_tree_dirty'] is False)
    require(all(type(source[key]) is str and re.fullmatch('[a-f0-9]{40}', source[key])
                for key in ('commit', 'tree')))
    require(type(manifest['wheel_sha256']) is str and re.fullmatch('[a-f0-9]{64}', manifest['wheel_sha256']))
    expected = manifest['files']
    require(type(expected) is dict and 0 < len(expected) <= MAX_INPUT_FILES)
    require(set(MODULES) <= set(expected))
    total = 0
    for name, record in expected.items():
        safe_relative(name)
        require(name != MANIFEST and not name.startswith(('megalodon/', '.git/')))
        require(type(record) is dict and set(record) == {'sha256', 'bytes', 'executable'})
        require(type(record['bytes']) is int and 0 <= record['bytes'] <= package.MAX_FILE)
        require(type(record['executable']) is bool)
        require(type(record['sha256']) is str and re.fullmatch('[a-f0-9]{64}', record['sha256']))
        total += record['bytes']
        require(total <= MAX_INPUT_BYTES)
    observed = {}
    for path in bundle.rglob('*'):
        require(not path.is_symlink())
        if path.is_dir():
            continue
        name = path.relative_to(bundle).as_posix()
        if name != MANIFEST:
            require(name in expected)
            observed[name] = file_record(path)
    require(same(observed, expected) and not (bundle / 'megalodon').exists())
    for directory in (bundle, bundle / 'tools', bundle / 'tests'):
        for name in ('megalodon', 'megalodon.py', 'megalodon.pyc', 'sitecustomize.py', 'usercustomize.py'):
            require(not (directory / name).exists())
    return manifest


def dependency_lock(bundle):
    result = {}
    for raw_line in (bundle / 'constraints/test-linux-cp311.txt').read_text().splitlines():
        line = raw_line.strip()
        if not line or line.startswith('#'):
            continue
        match = re.fullmatch(r'([A-Za-z0-9_.-]+)==([^\s]+) --hash=sha256:[a-f0-9]{64}', line)
        require(match is not None)
        name = re.sub('[-_.]+', '-', match[1]).lower()
        require(name not in result)
        result[name] = match[2]
    require(len(result) == 13)
    return result


def installed_environment(bundle, wheel_hash):
    prefix = Path(sys.prefix).resolve()
    require(sys.platform == 'linux' and os.geteuid() != 0 and sys.flags.isolated == 1)
    require(sys.dont_write_bytecode and sys.flags.optimize == 0 and sys.version_info[:2] == (3, 11))
    require(prefix != Path(sys.base_prefix).resolve() and site.ENABLE_USER_SITE is False)
    cfg = package.read_bounded(prefix / 'pyvenv.cfg', 8192).decode()
    values = [value.strip().lower() for line in cfg.splitlines()
              for key, separator, value in [line.partition('=')]
              if separator and key.strip().lower() == 'include-system-site-packages']
    require(values == ['false'])
    expected = dependency_lock(bundle)
    distributions = {}
    for dist in metadata.distributions():
        name = re.sub('[-_.]+', '-', dist.metadata['Name']).lower()
        require(name not in distributions)
        require(Path(dist.locate_file('')).resolve().is_relative_to(prefix))
        distributions[name] = dist
    require(set(distributions) == set(expected) | {'megalodon-defense'})
    require(all(distributions[name].version == version for name, version in expected.items()))
    direct = ci._json((distributions['megalodon-defense'].read_text('direct_url.json') or '{}').encode())
    require('dir_info' not in direct)
    require(direct.get('archive_info', {}).get('hashes', {}).get('sha256') == wheel_hash)
    return {'runtime': runtime(), 'dependency_versions': expected,
            'dependency_origins': 'inside_isolated_venv', 'system_site_packages': False,
            'user_site_enabled': False, 'project_install': 'local_wheel',
            'project_version': distributions['megalodon-defense'].version}


def project_origins(root):
    result = {}
    for name, module in tuple(sys.modules.items()):
        if name == 'megalodon' or name.startswith('megalodon.'):
            location = getattr(module, '__file__', None)
            require(location is not None)
            path = Path(location).resolve()
            require(path.is_relative_to(root))
            result[name] = path.relative_to(root).as_posix()
    require(bool(result))
    return result


def validated_receipt(directory, source):
    inputs = {name: package.read_bounded(directory / filename, ci.MAX_BYTES)
              for name, filename in INPUT_NAMES.items()}
    receipt = ci.build_receipt(source['commit'], source['tree'],
                              *(inputs[name] for name in INPUT_NAMES),
                              require_boundary_tripwires=True)
    return receipt, inputs


def run_installed(bundle, wheel, output):
    bundle = bundle.resolve(strict=True)
    require(Path.cwd().resolve() == bundle and not (bundle / 'megalodon').exists())
    manifest = verify_bundle(bundle)
    wheel_raw = package.read_bounded(wheel, package.MAX_PACKAGE)
    require(package.digest(wheel_raw) == manifest['wheel_sha256'])
    environment = installed_environment(bundle, manifest['wheel_sha256'])
    require(same(environment['runtime'], manifest['runtime']))
    require(output.is_dir() and not output.is_symlink() and not any(output.iterdir()))
    require(not output.resolve().is_relative_to(bundle))
    for name in ('PYTHONPATH', 'PYTHONHOME'):
        os.environ.pop(name, None)
    os.environ.update(PYTEST_DISABLE_PLUGIN_AUTOLOAD='1', PYTEST_PLUGINS='', PYTEST_ADDOPTS='',
                      PYTHONDONTWRITEBYTECODE='1')
    import megalodon
    root = Path(megalodon.__file__).resolve().parent
    require(root.is_relative_to(Path(sys.prefix).resolve()) and not root.is_relative_to(bundle))
    require(megalodon.__version__ == environment['project_version'])
    files, size = package.package_files(root)
    require(package.wheel_files(wheel_raw) == files)
    require(same(manifest['package'], {'file_map_sha256': package.digest(package.canonical(files)),
                                     'file_count': len(files), 'size_bytes': size}))
    write_json(output / 'installed-origin-before.json', {
        'environment': environment, 'package': manifest['package'], 'modules': project_origins(root)})
    import pytest
    result = pytest.main(['-ra', '-p', 'no:cacheprovider', '-o', 'junit_family=xunit1',
                         '--junitxml=' + str(output / INPUT_NAMES['junit']), *MODULES])
    write_json(output / 'installed-origin-after.json', {
        'environment': installed_environment(bundle, manifest['wheel_sha256']),
        'package': manifest['package'], 'modules': project_origins(root), 'pytest_exit_code': int(result)})
    require(result == 0)
    require(package.package_files(root) == (files, size))
    require(same(verify_bundle(bundle), manifest))
    commands = {
        'binding': ['tools/local_model_binding.py', 'validate', 'config/model-bindings/qwen.unbound.json'],
        'readiness': ['tools/local_model_readiness.py', '--binding', 'config/model-bindings/qwen.unbound.json'],
        'boundary': ['-m', 'megalodon', '--stage0-offline', 'stage0-status'],
    }
    for name, arguments in commands.items():
        raw = package.command([sys.executable, '-I', '-B', *arguments], bundle)
        with (output / INPUT_NAMES[name]).open('xb') as stream:
            stream.write(raw)
    receipt, _ = validated_receipt(output, manifest['source'])
    write_json(output / 'stage0-ci-receipt.json', receipt)
    require(same(verify_bundle(bundle), manifest))
    return receipt


def outcomes(raw, fixture_root=None):
    root = ElementTree.fromstring(raw.decode('utf-8'))
    result = {}
    for case in root.iter('testcase'):
        identity = (case.get('classname'), case.get('name'))
        require(all(type(value) is str and value for value in identity) and identity not in result)
        require(case.find('failure') is None and case.find('error') is None)
        skipped = case.find('skipped')
        skip_text = '' if skipped is None else skipped.text or ''
        if fixture_root is not None:
            prefix = str(fixture_root.resolve()) + '/'
            if skip_text.startswith(prefix):
                skip_text = skip_text[len(prefix):]
                location = re.fullmatch(r'([^:\n]+):([1-9][0-9]*): (.*)', skip_text, re.DOTALL)
                require(location is not None)
                safe_relative(location[1])
        properties = sorted((p.get('name'), p.get('value')) for p in case.findall('./properties/property'))
        result[identity] = {'outcome': 'passed' if skipped is None else 'skipped',
                            'skip': None if skipped is None else {'attributes': dict(skipped.attrib),
                                                                 'text': skip_text},
                            'properties': properties}
    require(bool(result))
    return [dict(classname=identity[0], name=identity[1], **value)
            for identity, value in sorted(result.items())]


def validate_origin(record, manifest, dependencies, files, *, after):
    require(set(record) == {'environment', 'package', 'modules'} | ({'pytest_exit_code'} if after else set()))
    if after:
        require(type(record['pytest_exit_code']) is int and record['pytest_exit_code'] == 0)
    require(same(record['package'], manifest['package']))
    environment = record['environment']
    require(type(environment) is dict and set(environment) == {
        'runtime', 'dependency_versions', 'dependency_origins', 'system_site_packages',
        'user_site_enabled', 'project_install', 'project_version'})
    require(same(environment['runtime'], manifest['runtime']))
    require(same(environment['dependency_versions'], dependencies))
    require(environment['dependency_origins'] == 'inside_isolated_venv')
    require(environment['system_site_packages'] is False and environment['user_site_enabled'] is False)
    require(environment['project_install'] == 'local_wheel')
    require(type(environment['project_version']) is str and 0 < len(environment['project_version']) <= 64)
    modules = record['modules']
    require(type(modules) is dict and modules.get('megalodon') == '__init__.py')
    require(0 < len(modules) <= package.MAX_FILES)
    for name, path in modules.items():
        require(type(name) is str and (name == 'megalodon' or name.startswith('megalodon.')))
        safe_relative(path)
        require(path in files)


def compare(checkout, bundle, wheel, source_output, installed_output):
    checkout = checkout.resolve(strict=True)
    manifest = verify_bundle(bundle)
    source = manifest['source']
    require(package.source_identity(checkout, source['commit'], source['tree']) == source)
    require(same(source_inputs(checkout), manifest['files']))
    wheel_raw = package.read_bounded(wheel, package.MAX_PACKAGE)
    require(package.digest(wheel_raw) == manifest['wheel_sha256'])
    files, size = source_package(checkout)
    require(package.wheel_files(wheel_raw) == files)
    require(same(manifest['package'], {'file_map_sha256': package.digest(package.canonical(files)),
                                     'file_count': len(files), 'size_bytes': size}))
    receipts, reports, hashes = {}, {}, {}
    for name, directory in (('source', source_output), ('installed', installed_output)):
        receipt, inputs = validated_receipt(directory, source)
        raw = package.read_bounded(directory / 'stage0-ci-receipt.json', ci.MAX_BYTES)
        require(same(ci._json(raw), receipt))
        hashes[name] = {'receipt': package.digest(raw), 'junit': package.digest(inputs['junit'])}
        reports[name] = outcomes(inputs['junit'], checkout if name == 'source' else bundle)
        # JUnit timing, output paths and timestamps differ; the full case outcomes
        # and properties are compared separately, without discarding a case.
        receipt['input_sha256'].pop('junit')
        receipts[name] = receipt
    require(same(receipts['source'], receipts['installed']))
    require(same(reports['source'], reports['installed']))
    before = read_json(installed_output / 'installed-origin-before.json')
    after = read_json(installed_output / 'installed-origin-after.json')
    dependencies = dependency_lock(bundle)
    validate_origin(before, manifest, dependencies, files, after=False)
    validate_origin(after, manifest, dependencies, files, after=True)
    require(same(before['environment'], after['environment']))
    receipt = receipts['source']
    return {'schema': 'megalodon-stage0-fixture-parity-v3', 'evidence_level': 'synthetic',
            'status': 'scoped_source_installed_equivalence', 'source': source,
            'selection': {'modules': list(MODULES), 'testcases': receipt['junit_testcases']},
            'comparison': {'fixture_inputs': 'exact_source_bytes',
                           'package_files': 'source_wheel_installed_equal',
                           'all_case_outcomes_and_properties': 'equal',
                           'skip_locations': 'same_relative_file_line_and_reason',
                           'v5_receipt_fields_except_junit_digest': 'equal'},
            'input_sha256': {'manifest': package.digest(package.read_bounded(bundle / MANIFEST)),
                             'wheel': manifest['wheel_sha256'], **hashes,
                             'installed_origin_before': package.digest(package.read_bounded(
                                 installed_output / 'installed-origin-before.json')),
                             'installed_origin_after': package.digest(package.read_bounded(
                                 installed_output / 'installed-origin-after.json'))},
            'package': manifest['package'], 'installed_environment': after['environment'],
            'installed_module_origin_checks': 'before_and_after_suite_inside_installed_package',
            'outcomes_sha256': package.digest(package.canonical(reports['source'])),
            'individual_receipt_source_package_parity': receipt['source_package_parity'],
            'tripwire_counts': None, 'tripwire_measurement': 'not_aggregated',
            'boundary_tripwire_probe': receipt['boundary_tripwire_probe'],
            'native_lanes': receipt['native_lanes'], 'independent_review': 'NOT_RECORDED',
            'owner_acceptance': 'NOT_RECORDED', 'authority': receipt['authority']}


def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='action', required=True)
    prepare_parser = commands.add_parser('prepare')
    for name in ('checkout', 'wheel', 'destination'):
        prepare_parser.add_argument('--' + name, type=Path, required=True)
    for name in ('commit', 'tree'):
        prepare_parser.add_argument('--' + name, required=True)
    run_parser = commands.add_parser('run-installed')
    for name in ('bundle', 'wheel', 'output'):
        run_parser.add_argument('--' + name, type=Path, required=True)
    compare_parser = commands.add_parser('compare')
    for name in ('checkout', 'bundle', 'wheel', 'source-output', 'installed-output'):
        compare_parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.action == 'prepare':
            manifest = prepare(args.checkout, args.commit, args.tree, args.wheel, args.destination)
            result = {'schema': manifest['schema'], 'source': manifest['source'],
                      'fixture_files': len(manifest['files']), 'package_directory_copied': False}
        elif args.action == 'run-installed':
            result = run_installed(args.bundle, args.wheel, args.output)
        else:
            result = compare(args.checkout, args.bundle, args.wheel, args.source_output, args.installed_output)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError,
            ElementTree.ParseError, package.subprocess.TimeoutExpired, package.zipfile.BadZipFile):
        print(DENIAL, file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True, separators=(',', ':'), allow_nan=False))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
