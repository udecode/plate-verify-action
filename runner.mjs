import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  appendFileSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const STICKY_MARKER = '<!-- plate-verify-summary -->';
// Production Ed25519 release public keys for udecode/plate-verify-action@v1.
export const PINNED_RELEASE_PUBLIC_KEYS = Object.freeze({
  'plate-release-v1': Object.freeze({
    crv: 'Ed25519',
    kid: 'plate-release-v1',
    kty: 'OKP',
    x: 'ut1NVrUVHfHLkSIZt-9rt1OJOR7dUN2N3lcKnT65mww',
  }),
});

function fromBase64Url(encoded) {
  if (!/^[\w-]+$/u.test(encoded)) return null;
  const padded = encoded
    .replaceAll('-', '+')
    .replaceAll('_', '/')
    .padEnd(Math.ceil(encoded.length / 4) * 4, '=');
  const binary = atob(padded);
  const bytes = new Uint8Array(new ArrayBuffer(binary.length));

  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }

  return bytes;
}

export async function verifyDownloadedBundle({
  bytes,
  expectedSha256,
  publicKeyJwk,
  signature,
  version,
}) {
  const actualSha256 = createHash('sha256').update(bytes).digest('hex');

  if (actualSha256 !== expectedSha256) {
    throw new Error(
      `Bundle SHA-256 mismatch: expected ${expectedSha256}, got ${actualSha256}.`
    );
  }

  const sigBytes = fromBase64Url(signature);

  if (!sigBytes) {
    throw new Error('Malformed Ed25519 release signature.');
  }
  const key = await crypto.subtle.importKey(
    'jwk',
    { crv: 'Ed25519', kty: 'OKP', x: publicKeyJwk.x },
    { name: 'Ed25519' },
    false,
    ['verify']
  );
  const valid = await crypto.subtle.verify(
    'Ed25519',
    key,
    sigBytes,
    new TextEncoder().encode(`plate-verify:${version}:${actualSha256}`)
  );

  if (!valid) {
    throw new Error('Bundle Ed25519 release signature verification failed.');
  }

  return actualSha256;
}

export async function fetchVerifiedBundle({
  apiKey,
  apiUrl,
  fetchImpl = globalThis.fetch,
  publicKeyJwk,
  publicKeysByKid,
  version,
}) {
  const baseUrl = apiUrl.replace(/\/+$/u, '');
  const response = await fetchImpl(
    `${baseUrl}/verify/releases/${encodeURIComponent(version)}`,
    {
      headers: { Authorization: `Bearer ${apiKey}` },
      method: 'GET',
    }
  );

  if (!response.ok) {
    throw new Error(
      `Failed to download plate-verify bundle (${response.status}): ${await response.text()}`
    );
  }

  const resolvedVersion =
    response.headers.get('x-plate-verify-version') ?? version;
  const expectedSha256 = response.headers.get('x-plate-verify-sha256') ?? '';
  const signature = response.headers.get('x-plate-verify-signature') ?? '';
  const kid = response.headers.get('x-plate-verify-kid') ?? 'release-v1';

  if (!expectedSha256 || !signature) {
    throw new Error(
      'Release response is missing X-Plate-Verify-Sha256 or X-Plate-Verify-Signature headers.'
    );
  }

  const keyStore = publicKeysByKid ?? PINNED_RELEASE_PUBLIC_KEYS;
  const resolvedKey =
    publicKeyJwk ?? (Object.hasOwn(keyStore, kid) ? keyStore[kid] : undefined);

  if (!resolvedKey) {
    throw new Error(
      `Release signing key id "${kid}" is not in the pinned trust store.`
    );
  }

  const bytes = new Uint8Array(await response.arrayBuffer());

  await verifyDownloadedBundle({
    bytes,
    expectedSha256,
    publicKeyJwk: resolvedKey,
    signature,
    version: resolvedVersion,
  });

  return { bytes, kid, sha256: expectedSha256, version: resolvedVersion };
}

export async function postOrUpdatePrComment({
  body,
  fetchImpl = globalThis.fetch,
  githubToken,
  prNumber,
  repository,
}) {
  if (!githubToken || !repository || !prNumber) return { posted: false };

  const headers = {
    Accept: 'application/vnd.github+json',
    Authorization: `Bearer ${githubToken}`,
    'Content-Type': 'application/json',
    'X-GitHub-Api-Version': '2022-11-28',
  };
  const commentsUrl = `https://api.github.com/repos/${repository}/issues/${prNumber}/comments`;

  try {
    const listRes = await fetchImpl(commentsUrl, { headers });

    if (!listRes.ok) {
      // Fork PRs commonly return 403 on write tokens; warn and never fail CI.
      console.warn(
        `plate-verify-action: skipping PR comment (HTTP ${listRes.status}).`
      );

      return { posted: false };
    }
    const comments = await listRes.json();
    const existing = comments.find(
      (comment) =>
        typeof comment.body === 'string' && comment.body.includes(STICKY_MARKER)
    );
    const targetUrl = existing
      ? `https://api.github.com/repos/${repository}/issues/comments/${existing.id}`
      : commentsUrl;
    const writeRes = await fetchImpl(targetUrl, {
      body: JSON.stringify({ body }),
      headers,
      method: existing ? 'PATCH' : 'POST',
    });

    if (!writeRes.ok) {
      console.warn(
        `plate-verify-action: unable to write PR comment (HTTP ${writeRes.status}).`
      );

      return { posted: false };
    }

    return { posted: true };
  } catch (error) {
    console.warn(
      `plate-verify-action: PR comment skipped (${error instanceof Error ? error.message : String(error)}).`
    );

    return { posted: false };
  }
}

async function main() {
  const entry = process.env.INPUT_ENTRY || 'src/editor.ts';
  const exportName = process.env.INPUT_EXPORT_NAME || '';
  const suites = process.env.INPUT_SUITES || 'editor,sync-security,ai-sandbox';
  const config = process.env.INPUT_CONFIG || '';
  const seed = process.env.INPUT_SEED || '1337';
  const baseline = process.env.INPUT_BASELINE || '';
  const sarifFile =
    process.env.INPUT_SARIF_FILE || '.plate-verify/results.sarif';
  const apiUrl = process.env.INPUT_API_URL || 'https://api.platejs.org';
  const version = process.env.INPUT_VERSION || 'latest';
  const explicitBundlePath = process.env.INPUT_BUNDLE_PATH || '';
  const offline = process.env.INPUT_OFFLINE === 'true';
  const licenseJwt = process.env.INPUT_LICENSE_JWT || '';
  const shouldComment = process.env.INPUT_COMMENT_PR !== 'false';

  let scratchDir = '';
  let bundlePath = explicitBundlePath ? resolve(explicitBundlePath) : '';
  let exitCode = 2;

  try {
    if (!bundlePath) {
      const apiKey = process.env.PLATE_VERIFY_KEY;

      if (!apiKey) {
        throw new Error(
          'PLATE_VERIFY_KEY secret is required when bundle-path is not set.'
        );
      }
      const hasPinnedReleaseKeys =
        Object.keys(PINNED_RELEASE_PUBLIC_KEYS).length > 0;
      const keyMapFromEnv =
        !hasPinnedReleaseKeys &&
        process.env.PLATE_VERIFY_RELEASE_PUBLIC_KEYS_JSON
          ? JSON.parse(process.env.PLATE_VERIFY_RELEASE_PUBLIC_KEYS_JSON)
          : undefined;
      const singleKeyFromEnv =
        !hasPinnedReleaseKeys &&
        process.env.PLATE_VERIFY_RELEASE_PUBLIC_KEY_JSON
          ? JSON.parse(process.env.PLATE_VERIFY_RELEASE_PUBLIC_KEY_JSON)
          : undefined;
      const downloaded = await fetchVerifiedBundle({
        apiKey,
        apiUrl,
        publicKeyJwk: singleKeyFromEnv,
        publicKeysByKid: hasPinnedReleaseKeys
          ? PINNED_RELEASE_PUBLIC_KEYS
          : keyMapFromEnv,
        version,
      });

      scratchDir = mkdtempSync(join(tmpdir(), 'plate-verify-action-'));
      bundlePath = join(scratchDir, 'plate-verify.mjs');
      writeFileSync(bundlePath, downloaded.bytes);
    }

    const summaryScratch = mkdtempSync(join(tmpdir(), 'plate-verify-summary-'));
    const summaryPath = join(summaryScratch, 'summary.md');

    const cliArgs = [
      bundlePath,
      entry,
      '--suite',
      suites,
      '--seed',
      seed,
      '--format',
      'sarif',
      '--out',
      sarifFile,
      '--summary-out',
      summaryPath,
      '--api-url',
      apiUrl,
    ];

    if (exportName) cliArgs.push('--export', exportName);
    if (config) cliArgs.push('--config', config);
    if (baseline) cliArgs.push('--baseline', baseline);
    if (offline) cliArgs.push('--offline');
    if (licenseJwt) cliArgs.push('--license-jwt', licenseJwt);

    const run = spawnSync(process.execPath, cliArgs, {
      cwd: process.cwd(),
      env: process.env,
      stdio: 'inherit',
    });

    exitCode = run.status ?? 2;

    if (existsSync(summaryPath)) {
      const summaryMarkdown = readFileSync(summaryPath, 'utf-8');

      if (process.env.GITHUB_STEP_SUMMARY) {
        appendFileSync(
          process.env.GITHUB_STEP_SUMMARY,
          summaryMarkdown,
          'utf-8'
        );
      }
      if (shouldComment && process.env.GITHUB_EVENT_PATH) {
        try {
          const event = JSON.parse(
            readFileSync(process.env.GITHUB_EVENT_PATH, 'utf-8')
          );
          const prNumber = event.pull_request?.number;

          if (prNumber) {
            await postOrUpdatePrComment({
              body: summaryMarkdown,
              githubToken: process.env.GITHUB_TOKEN,
              prNumber,
              repository: process.env.GITHUB_REPOSITORY,
            });
          }
        } catch {
          // Ignore malformed event payload.
        }
      }
    }
    rmSync(summaryScratch, { force: true, recursive: true });
    process.exitCode = exitCode;
  } catch (error) {
    console.error(
      `plate-verify-action error: ${error instanceof Error ? error.message : String(error)}`
    );
    exitCode = 2;
    process.exitCode = 2;
  } finally {
    if (process.env.GITHUB_OUTPUT) {
      appendFileSync(
        process.env.GITHUB_OUTPUT,
        `exit-code=${exitCode}\n`,
        'utf-8'
      );
    }
    if (scratchDir) rmSync(scratchDir, { force: true, recursive: true });
  }
}

const isDirectEntry = (() => {
  if (!process.argv[1]) return false;
  try {
    return (
      import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href
    );
  } catch {
    return import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
  }
})();

if (isDirectEntry) {
  await main();
}
