#!/usr/bin/env python3
"""Read-only admission policy for an explicitly requested BroAuth publication."""

import argparse
import json
import os
from pathlib import Path
import re
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

REPOSITORY = 'dodial582/broauth'
WORKFLOW = '.github/workflows/release.yml'
ISSUER = 'https://token.actions.githubusercontent.com'
IDENTITY = f'https://github.com/{REPOSITORY}/{WORKFLOW}@refs/heads/main'
ROOT = Path(__file__).resolve().parents[1]
SHA = re.compile(r'[0-9a-f]{40}\Z')
DIGEST = re.compile(r'sha256:[0-9a-f]{64}\Z')
VERSION_TAG = re.compile(r'v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?\Z')
REQUIRED_CI = (
    'what changed (docs-only, or code?)',
    'fmt, clippy, test',
    'security-critical',
    'live Docker deployment E2E',
    '@broauth/client: Node 22 build and no-server security tests',
    '@broauth/client: Node 24 build and no-server security tests',
    'cargo-deny (licenses, advisories, bans, sources)',
    'k8s manifest static assertions (cluster-free)',
    'cargo-fuzz (60s per target, every attacker-reachable parser)',
    'broauth-web (wasm32 clippy + committed-bundle drift check + headless-Chrome tests)',
    'committed-secret scan (allowlist-based)',
    'every #[ignore] carries a reason',
    'cited commits and runs exist',
    'pinned toolchain, base images and Actions',
)


class PolicyError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise PolicyError(message)


class GitHub:
    def __init__(self, token=None):
        self.token = token if token is not None else os.environ.get('GH_TOKEN', '')
        require(bool(self.token), 'GH_TOKEN is required for read-only release admission')

    def get(self, path):
        request = Request('https://api.github.com/' + path, headers={
            'Authorization': 'Bearer ' + self.token,
            'Accept': 'application/vnd.github+json',
            'X-GitHub-Api-Version': '2022-11-28',
        })
        try:
            with urlopen(request, timeout=30) as response:
                return json.load(response)
        except HTTPError as exc:
            raise PolicyError(f'GitHub read failed with HTTP {exc.code}: {path.split("?", 1)[0]}') from None
        except URLError:
            raise PolicyError('GitHub read failed: transport unavailable') from None

    def pages(self, path, key=None):
        result = []
        for page in range(1, 101):
            separator = '&' if '?' in path else '?'
            data = self.get(f'{path}{separator}per_page=100&page={page}')
            values = data[key] if key is not None else data
            require(isinstance(values, list), 'unexpected paginated GitHub response')
            result.extend(values)
            if len(values) < 100:
                return result
        raise PolicyError('GitHub pagination exceeded the fail-closed limit')


def components(path=ROOT / 'release/components.json'):
    values = json.loads(Path(path).read_text())
    require(isinstance(values, list) and values, 'empty component inventory')
    names = set()
    services = set()
    for value in values:
        require(set(value) == {'image', 'dockerfile', 'compose_services'}, 'invalid component schema')
        name = value['image']
        require(isinstance(name, str) and re.fullmatch(r'broauth-[a-z0-9-]+', name), 'invalid component name')
        require(name not in names, 'duplicate release component')
        names.add(name)
        dockerfile = Path(value['dockerfile'])
        require(not dockerfile.is_absolute() and '..' not in dockerfile.parts,
                'component Dockerfile escapes repository')
        require((ROOT / dockerfile).is_file(), f'missing Dockerfile for {name}')
        require(isinstance(value['compose_services'], list), 'invalid compose service list')
        for service in value['compose_services']:
            require(isinstance(service, str) and re.fullmatch(r'[a-z0-9-]+', service), 'invalid compose service')
            require(service not in services, 'duplicate compose service assignment')
            services.add(service)
    return values


def tag_commit(api, tag):
    value = api.get(f'repos/{REPOSITORY}/git/ref/tags/{quote(tag, safe="")}')['object']
    for _ in range(8):
        require(SHA.fullmatch(value.get('sha', '')) is not None, 'invalid tag object SHA')
        if value.get('type') == 'commit':
            return value['sha']
        require(value.get('type') == 'tag', 'tag does not identify a commit')
        value = api.get(f'repos/{REPOSITORY}/git/tags/{value["sha"]}')['object']
    raise PolicyError('tag nesting exceeds the fail-closed limit')


def successful_ci(api, source, repository_id):
    query = urlencode({'head_sha': source, 'event': 'push', 'branch': 'main', 'status': 'success'})
    runs = api.pages(f'repos/{REPOSITORY}/actions/workflows/ci.yml/runs?{query}', 'workflow_runs')
    for run in runs:
        if not (run.get('head_sha') == source and run.get('event') == 'push'
                and run.get('head_branch') == 'main' and run.get('status') == 'completed'
                and run.get('conclusion') == 'success'
                and run.get('path') == '.github/workflows/ci.yml'
                and run.get('head_repository', {}).get('id') == repository_id
                and run.get('repository', {}).get('id') == repository_id):
            continue
        attempt = run.get('run_attempt')
        require(isinstance(attempt, int) and attempt > 0, 'CI run attempt is absent')
        jobs = api.pages(f'repos/{REPOSITORY}/actions/runs/{run["id"]}/attempts/{attempt}/jobs', 'jobs')
        if not jobs or any(job.get('status') != 'completed' or job.get('conclusion') != 'success' for job in jobs):
            continue
        if all(sum(job.get('name', '').startswith(prefix) for job in jobs) == 1 for prefix in REQUIRED_CI):
            return run['id'], attempt
    raise PolicyError('no successful main-push CI with every required job for the exact source SHA')


def admit(api, source, channel, version_tag, workflow_sha, workflow_ref, repository):
    require(repository == REPOSITORY, 'unexpected repository identity')
    require(workflow_ref == 'refs/heads/main', 'release dispatch must use the main workflow ref')
    require(SHA.fullmatch(source or '') is not None, 'source must be a full lowercase 40-hex SHA')
    require(SHA.fullmatch(workflow_sha or '') is not None, 'invalid workflow source SHA')
    require(channel in {'edge', 'version'}, 'unknown publication channel')
    repo = api.get(f'repos/{REPOSITORY}')
    require(repo.get('full_name') == REPOSITORY and repo.get('default_branch') == 'main',
            'repository identity/default branch changed')
    tip = api.get(f'repos/{REPOSITORY}/commits/main')['sha']
    require(tip == workflow_sha, 'main moved from the workflow source; dispatch again deliberately')
    commit = api.get(f'repos/{REPOSITORY}/commits/{source}')
    require(commit.get('sha') == source, 'source commit did not resolve exactly')
    comparison = api.get(f'repos/{REPOSITORY}/compare/{source}...{tip}')
    require(comparison.get('status') in {'ahead', 'identical'}
            and comparison.get('merge_base_commit', {}).get('sha') == source,
            'source is not reachable from current main')
    if channel == 'edge':
        require(not version_tag, 'edge publication must not specify a version tag')
        require(source == tip, 'edge publication must select the exact current main tip')
        version = ''
    else:
        require(VERSION_TAG.fullmatch(version_tag or '') is not None, 'version requires an existing v<semver> tag')
        require(tag_commit(api, version_tag) == source, 'version tag target does not equal the requested source')
        version = version_tag[1:]
    ci_run, ci_attempt = successful_ci(api, source, repo['id'])
    return {'schema': 1, 'repository': REPOSITORY, 'source': source, 'channel': channel,
            'version_tag': version_tag, 'version': version, 'workflow_sha': workflow_sha,
            'main_tip': tip, 'ci_run_id': ci_run, 'ci_run_attempt': ci_attempt}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', required=True)
    parser.add_argument('--channel', required=True, choices=['edge', 'version'])
    parser.add_argument('--version-tag', default='')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        request = admit(GitHub(), args.source, args.channel, args.version_tag,
                        os.environ.get('GITHUB_SHA', ''), os.environ.get('GITHUB_REF', ''),
                        os.environ.get('GITHUB_REPOSITORY', ''))
        inventory = components()
        args.output.write_text(json.dumps(request, sort_keys=True, indent=2) + '\n')
        output = os.environ.get('GITHUB_OUTPUT')
        if output:
            values = {'sha': request['source'], 'channel': request['channel'],
                      'version': request['version'], 'ci_run_id': str(request['ci_run_id']),
                      'targets': json.dumps([{'image': c['image'], 'dockerfile': c['dockerfile']} for c in inventory], separators=(',', ':')),
                      'images': json.dumps([c['image'] for c in inventory], separators=(',', ':'))}
            with open(output, 'a') as stream:
                for key, value in values.items():
                    stream.write(f'{key}={value}\n')
        print(f'admitted exact source {request["source"]} via CI {request["ci_run_id"]} attempt {request["ci_run_attempt"]}')
        return 0
    except (PolicyError, OSError, ValueError, KeyError) as exc:
        print(f'release admission refused: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
