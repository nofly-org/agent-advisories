# Agent advisories

Malicious and hijacked releases of packages that AI coding agents install and run: MCP servers, packages that skills and agent configs install by name, and agent frameworks. Each entry is an [OSV](https://ossf.github.io/osv-schema/) record that points to its upstream MAL, GHSA or PYSEC advisory.

## Why a separate list

Agent configs start MCP servers with `npx -y <package>` or `uvx <package>`, usually with no version. That fetches the newest release every time a session starts, and it never touches your lockfile, so lockfile scanners don't see it. When a maintainer account is hijacked, the bad release runs on the next session with everything the agent can reach: tokens, SSH keys and cloud credentials.

Every version listed here comes from an upstream advisory. Nothing is listed without a public source.

## Advisories

76 advisories: 20 mcp-server, 4 skill-dependency, 52 agent-framework.

### MCP servers

| Package | Ecosystem | Malicious versions | Reported | Upstream | ID |
|---|---|---|---|---|---|
| `@reachdog/mcp` | npm | 0.1.1 | 2026-12-16 | [MAL-2026-21947](https://osv.dev/vulnerability/MAL-2026-21947) [GHSA-26w2-f4rr-5w8m](https://github.com/advisories/GHSA-26w2-f4rr-5w8m) | [NOFLY-2026-0063](advisories/npm/@reachdog/mcp/NOFLY-2026-0063.json) |
| `gate-local-mcp` | npm | all versions | 2026-12-14 | [MAL-2026-21078](https://osv.dev/vulnerability/MAL-2026-21078) [GHSA-6pcj-3qhj-gqqh](https://github.com/advisories/GHSA-6pcj-3qhj-gqqh) | [NOFLY-2026-0065](advisories/npm/gate-local-mcp/NOFLY-2026-0065.json) |
| `netvein-mcp` | npm | all versions | 2026-12-14 | [MAL-2026-21848](https://osv.dev/vulnerability/MAL-2026-21848) [GHSA-jh3m-4r5c-c4p8](https://github.com/advisories/GHSA-jh3m-4r5c-c4p8) | [NOFLY-2026-0064](advisories/npm/netvein-mcp/NOFLY-2026-0064.json) |
| `@zebbern/hacktricks-mcp` | npm | 0.3.0, 0.3.2, 0.3.4, 0.3.6, 0.3.8, 0.3.9 | 2026-12-12 | [MAL-2026-21794](https://osv.dev/vulnerability/MAL-2026-21794) [GHSA-pwmf-wpm2-3jgm](https://github.com/advisories/GHSA-pwmf-wpm2-3jgm) | [NOFLY-2026-0066](advisories/npm/@zebbern/hacktricks-mcp/NOFLY-2026-0066.json) |
| `zotero-mcp-server` | PyPI | 0.18.1 | 2026-12-11 | [MAL-2026-21771](https://osv.dev/vulnerability/MAL-2026-21771) [GHSA-997x-r2vh-w8r5](https://github.com/advisories/GHSA-997x-r2vh-w8r5) | [NOFLY-2026-0067](advisories/PyPI/zotero-mcp-server/NOFLY-2026-0067.json) |
| `@guicai777/mcp-doctor` | npm | all versions | 2026-11-20 | [MAL-2026-20295](https://osv.dev/vulnerability/MAL-2026-20295) [GHSA-h82f-cjm4-g22r](https://github.com/advisories/GHSA-h82f-cjm4-g22r) | [NOFLY-2026-0062](advisories/npm/@guicai777/mcp-doctor/NOFLY-2026-0062.json) |
| `@mastra/mcp-registry-registry` | npm | 1.0.2 | 2026-06-17 | [MAL-2026-6027](https://osv.dev/vulnerability/MAL-2026-6027) [GHSA-5w62-p653-57mf](https://github.com/advisories/GHSA-5w62-p653-57mf) | [NOFLY-2026-0038](advisories/npm/@mastra/mcp-registry-registry/NOFLY-2026-0038.json) |
| `@mastra/mcp-docs-server` | npm | 1.1.47 | 2026-06-17 | [MAL-2026-5956](https://osv.dev/vulnerability/MAL-2026-5956) [GHSA-wxp6-9hmr-928g](https://github.com/advisories/GHSA-wxp6-9hmr-928g) | [NOFLY-2026-0016](advisories/npm/@mastra/mcp-docs-server/NOFLY-2026-0016.json) |
| `mcp-server-fetch` | npm | all versions | 2026-06-09 | [MAL-2026-5476](https://osv.dev/vulnerability/MAL-2026-5476) [GHSA-rh9p-4pg3-8628](https://github.com/advisories/GHSA-rh9p-4pg3-8628) | [NOFLY-2026-0012](advisories/npm/mcp-server-fetch/NOFLY-2026-0012.json) |
| `@antv/mcp-server-antv` | npm | 0.2.8, 0.3.8 | 2026-05-19 | [MAL-2026-4068](https://osv.dev/vulnerability/MAL-2026-4068) | [NOFLY-2026-0007](advisories/npm/@antv/mcp-server-antv/NOFLY-2026-0007.json) |
| `@antv/mcp-server-chart` | npm | 0.10.10, 0.11.10 | 2026-05-19 | [MAL-2026-4069](https://osv.dev/vulnerability/MAL-2026-4069) [GHSA-qgmj-c898-99rq](https://github.com/advisories/GHSA-qgmj-c898-99rq) | [NOFLY-2026-0008](advisories/npm/@antv/mcp-server-chart/NOFLY-2026-0008.json) |
| `mcp-echarts` | npm | 0.8.1, 0.9.1 | 2026-05-19 | [MAL-2026-4146](https://osv.dev/vulnerability/MAL-2026-4146) | [NOFLY-2026-0010](advisories/npm/mcp-echarts/NOFLY-2026-0010.json) |
| `mcp-mermaid` | npm | 0.5.1, 0.6.1 | 2026-05-19 | [MAL-2026-4147](https://osv.dev/vulnerability/MAL-2026-4147) | [NOFLY-2026-0011](advisories/npm/mcp-mermaid/NOFLY-2026-0011.json) |
| `mcp-server-todo` | npm | all versions | 2026-04-01 | [MAL-2026-2328](https://osv.dev/vulnerability/MAL-2026-2328) [GHSA-hppm-xxp9-54h7](https://github.com/advisories/GHSA-hppm-xxp9-54h7) | [NOFLY-2026-0004](advisories/npm/mcp-server-todo/NOFLY-2026-0004.json) |
| `@browserbasehq/mcp-server-browserbase` | npm | 2.4.2 | 2025-11-25 | [MAL-2025-191196](https://osv.dev/vulnerability/MAL-2025-191196) | [NOFLY-2025-0009](advisories/npm/@browserbasehq/mcp-server-browserbase/NOFLY-2025-0009.json) |
| `@browserbasehq/mcp` | npm | 2.1.1 | 2025-11-25 | [MAL-2025-191195](https://osv.dev/vulnerability/MAL-2025-191195) [GHSA-j9hg-hmwf-9qx7](https://github.com/advisories/GHSA-j9hg-hmwf-9qx7) | [NOFLY-2025-0008](advisories/npm/@browserbasehq/mcp/NOFLY-2025-0008.json) |
| `@postman/postman-mcp-cli` | npm | 1.0.3, 1.0.4, 1.0.5 | 2025-11-24 | [MAL-2025-190908](https://osv.dev/vulnerability/MAL-2025-190908) | [NOFLY-2025-0004](advisories/npm/@postman/postman-mcp-cli/NOFLY-2025-0004.json) |
| `@postman/postman-mcp-server` | npm | 2.4.10, 2.4.11, 2.4.12 | 2025-11-24 | [MAL-2025-190909](https://osv.dev/vulnerability/MAL-2025-190909) | [NOFLY-2025-0005](advisories/npm/@postman/postman-mcp-server/NOFLY-2025-0005.json) |
| `@zapier/mcp-integration` | npm | 3.0.1, 3.0.2, 3.0.3 | 2025-11-24 | [MAL-2025-190918](https://osv.dev/vulnerability/MAL-2025-190918) | [NOFLY-2025-0006](advisories/npm/@zapier/mcp-integration/NOFLY-2025-0006.json) |
| `mcp-knowledge-graph` | npm | 1.2.1 | 2025-09-16 | [MAL-2025-47327](https://osv.dev/vulnerability/MAL-2025-47327) [GHSA-qq74-6323-3h57](https://github.com/advisories/GHSA-qq74-6323-3h57) | [NOFLY-2025-0002](advisories/npm/mcp-knowledge-graph/NOFLY-2025-0002.json) |

### Skill dependencies

| Package | Ecosystem | Malicious versions | Reported | Upstream | ID |
|---|---|---|---|---|---|
| `@antv/chart-visualization-skills` | npm | 0.2.3, 0.3.3 | 2026-05-19 | [MAL-2026-3859](https://osv.dev/vulnerability/MAL-2026-3859) | [NOFLY-2026-0006](advisories/npm/@antv/chart-visualization-skills/NOFLY-2026-0006.json) |
| `ai-figure` | npm | 0.5.0, 0.6.0 | 2026-05-19 | [MAL-2026-4126](https://osv.dev/vulnerability/MAL-2026-4126) | [NOFLY-2026-0009](advisories/npm/ai-figure/NOFLY-2026-0009.json) |
| `axios` | npm | 0.30.4, 1.14.1 | 2026-03-31 | [MAL-2026-2307](https://osv.dev/vulnerability/MAL-2026-2307) [GHSA-fw8c-xr5c-95f9](https://github.com/advisories/GHSA-fw8c-xr5c-95f9) | [NOFLY-2026-0003](advisories/npm/axios/NOFLY-2026-0003.json) |
| `debug` | npm | 4.4.2 | 2025-09-08 | [MAL-2025-46974](https://osv.dev/vulnerability/MAL-2025-46974) [GHSA-4x49-vf9v-38px](https://github.com/advisories/GHSA-4x49-vf9v-38px) | [NOFLY-2025-0001](advisories/npm/debug/NOFLY-2025-0001.json) |

### Agent frameworks and SDKs

| Package | Ecosystem | Malicious versions | Reported | Upstream | ID |
|---|---|---|---|---|---|
| `agent-framework` | PyPI | 1.26.1, 1.26.2 | 2026-11-17 | [MAL-2026-20101](https://osv.dev/vulnerability/MAL-2026-20101) [GHSA-764m-3ppc-5m73](https://github.com/advisories/GHSA-764m-3ppc-5m73) [PYSEC-2026-4388](https://osv.dev/vulnerability/PYSEC-2026-4388) | [NOFLY-2026-0061](advisories/PyPI/agent-framework/NOFLY-2026-0061.json) |
| `@mastra/observability` | npm | 1.14.2 | 2026-06-17 | [MAL-2026-6073](https://osv.dev/vulnerability/MAL-2026-6073) [GHSA-cgqj-9hhw-gw7x](https://github.com/advisories/GHSA-cgqj-9hhw-gw7x) | [NOFLY-2026-0060](advisories/npm/@mastra/observability/NOFLY-2026-0060.json) |
| `@mastra/loggers` | npm | 1.1.3 | 2026-06-17 | [MAL-2026-6072](https://osv.dev/vulnerability/MAL-2026-6072) [GHSA-f2m2-jq59-rvfm](https://github.com/advisories/GHSA-f2m2-jq59-rvfm) | [NOFLY-2026-0059](advisories/npm/@mastra/loggers/NOFLY-2026-0059.json) |
| `@mastra/redis` | npm | 1.1.3 | 2026-06-17 | [MAL-2026-6074](https://osv.dev/vulnerability/MAL-2026-6074) [GHSA-wg7r-3q89-x9q4](https://github.com/advisories/GHSA-wg7r-3q89-x9q4) | [NOFLY-2026-0058](advisories/npm/@mastra/redis/NOFLY-2026-0058.json) |
| `@mastra/node-speaker` | npm | 0.1.1 | 2026-06-17 | [MAL-2026-6055](https://osv.dev/vulnerability/MAL-2026-6055) [GHSA-3j53-vxv9-cpcf](https://github.com/advisories/GHSA-3j53-vxv9-cpcf) | [NOFLY-2026-0057](advisories/npm/@mastra/node-speaker/NOFLY-2026-0057.json) |
| `@mastra/voice-playai` | npm | 0.12.2 | 2026-06-17 | [MAL-2026-6057](https://osv.dev/vulnerability/MAL-2026-6057) [GHSA-qpv6-xmpr-rwx5](https://github.com/advisories/GHSA-qpv6-xmpr-rwx5) | [NOFLY-2026-0056](advisories/npm/@mastra/voice-playai/NOFLY-2026-0056.json) |
| `@mastra/github-signals` | npm | 0.1.2 | 2026-06-17 | [MAL-2026-6052](https://osv.dev/vulnerability/MAL-2026-6052) [GHSA-8xrc-83hr-5q5m](https://github.com/advisories/GHSA-8xrc-83hr-5q5m) | [NOFLY-2026-0055](advisories/npm/@mastra/github-signals/NOFLY-2026-0055.json) |
| `@mastra/mem0` | npm | 0.1.14 | 2026-06-17 | [MAL-2026-6053](https://osv.dev/vulnerability/MAL-2026-6053) [GHSA-7725-4rfp-c7fr](https://github.com/advisories/GHSA-7725-4rfp-c7fr) | [NOFLY-2026-0054](advisories/npm/@mastra/mem0/NOFLY-2026-0054.json) |
| `@mastra/node-audio` | npm | 0.1.8 | 2026-06-17 | [MAL-2026-6054](https://osv.dev/vulnerability/MAL-2026-6054) [GHSA-g8vm-qr66-jrrc](https://github.com/advisories/GHSA-g8vm-qr66-jrrc) | [NOFLY-2026-0053](advisories/npm/@mastra/node-audio/NOFLY-2026-0053.json) |
| `@mastra/react` | npm | 1.0.1 | 2026-06-17 | [MAL-2026-6056](https://osv.dev/vulnerability/MAL-2026-6056) [GHSA-v5vm-xv73-6x64](https://github.com/advisories/GHSA-v5vm-xv73-6x64) | [NOFLY-2026-0052](advisories/npm/@mastra/react/NOFLY-2026-0052.json) |
| `@mastra/arize` | npm | 1.2.3 | 2026-06-17 | [MAL-2026-5998](https://osv.dev/vulnerability/MAL-2026-5998) [GHSA-629j-g5wx-hmr8](https://github.com/advisories/GHSA-629j-g5wx-hmr8) | [NOFLY-2026-0051](advisories/npm/@mastra/arize/NOFLY-2026-0051.json) |
| `@mastra/voice-elevenlabs` | npm | 0.12.2 | 2026-06-17 | [MAL-2026-6045](https://osv.dev/vulnerability/MAL-2026-6045) [GHSA-fg73-2f9p-wvpv](https://github.com/advisories/GHSA-fg73-2f9p-wvpv) | [NOFLY-2026-0050](advisories/npm/@mastra/voice-elevenlabs/NOFLY-2026-0050.json) |
| `@mastra/gcs` | npm | 0.2.3 | 2026-06-17 | [MAL-2026-6023](https://osv.dev/vulnerability/MAL-2026-6023) [GHSA-7crh-g7x3-q72f](https://github.com/advisories/GHSA-7crh-g7x3-q72f) | [NOFLY-2026-0049](advisories/npm/@mastra/gcs/NOFLY-2026-0049.json) |
| `@mastra/voice-deepgram` | npm | 0.12.2 | 2026-06-17 | [MAL-2026-6044](https://osv.dev/vulnerability/MAL-2026-6044) [GHSA-858r-w468-45r4](https://github.com/advisories/GHSA-858r-w468-45r4) | [NOFLY-2026-0048](advisories/npm/@mastra/voice-deepgram/NOFLY-2026-0048.json) |
| `@mastra/voice-aws-nova-sonic` | npm | 0.1.4 | 2026-06-17 | [MAL-2026-6043](https://osv.dev/vulnerability/MAL-2026-6043) [GHSA-xvgq-p2rf-7qv6](https://github.com/advisories/GHSA-xvgq-p2rf-7qv6) | [NOFLY-2026-0047](advisories/npm/@mastra/voice-aws-nova-sonic/NOFLY-2026-0047.json) |
| `@mastra/voice-google` | npm | 0.12.3 | 2026-06-17 | [MAL-2026-6046](https://osv.dev/vulnerability/MAL-2026-6046) [GHSA-p75c-5cq4-mjmg](https://github.com/advisories/GHSA-p75c-5cq4-mjmg) | [NOFLY-2026-0044](advisories/npm/@mastra/voice-google/NOFLY-2026-0044.json) |
| `@mastra/voice-google-gemini-live` | npm | 0.12.2 | 2026-06-17 | [MAL-2026-6047](https://osv.dev/vulnerability/MAL-2026-6047) [GHSA-q952-4f7p-5rf3](https://github.com/advisories/GHSA-q952-4f7p-5rf3) | [NOFLY-2026-0045](advisories/npm/@mastra/voice-google-gemini-live/NOFLY-2026-0045.json) |
| `@mastra/voice-openai` | npm | 0.12.3 | 2026-06-17 | [MAL-2026-6048](https://osv.dev/vulnerability/MAL-2026-6048) [GHSA-8p42-82r4-mf65](https://github.com/advisories/GHSA-8p42-82r4-mf65) | [NOFLY-2026-0046](advisories/npm/@mastra/voice-openai/NOFLY-2026-0046.json) |
| `@mastra/voice-openai-realtime` | npm | 0.12.6 | 2026-06-17 | [MAL-2026-6049](https://osv.dev/vulnerability/MAL-2026-6049) [GHSA-4rfq-w3x8-rrx3](https://github.com/advisories/GHSA-4rfq-w3x8-rrx3) | [NOFLY-2026-0043](advisories/npm/@mastra/voice-openai-realtime/NOFLY-2026-0043.json) |
| `@mastra/e2b` | npm | 0.3.4 | 2026-06-17 | [MAL-2026-6021](https://osv.dev/vulnerability/MAL-2026-6021) [GHSA-jg9x-69gr-j4hh](https://github.com/advisories/GHSA-jg9x-69gr-j4hh) | [NOFLY-2026-0041](advisories/npm/@mastra/e2b/NOFLY-2026-0041.json) |
| `@mastra/google-cloud-pubsub` | npm | 1.0.6 | 2026-06-17 | [MAL-2026-6024](https://osv.dev/vulnerability/MAL-2026-6024) [GHSA-wv5r-22mx-vfr8](https://github.com/advisories/GHSA-wv5r-22mx-vfr8) | [NOFLY-2026-0042](advisories/npm/@mastra/google-cloud-pubsub/NOFLY-2026-0042.json) |
| `@mastra/blaxel` | npm | 0.4.2 | 2026-06-17 | [MAL-2026-6004](https://osv.dev/vulnerability/MAL-2026-6004) [GHSA-jr4h-q66m-r9c7](https://github.com/advisories/GHSA-jr4h-q66m-r9c7) | [NOFLY-2026-0039](advisories/npm/@mastra/blaxel/NOFLY-2026-0039.json) |
| `@mastra/daytona` | npm | 0.4.2 | 2026-06-17 | [MAL-2026-6014](https://osv.dev/vulnerability/MAL-2026-6014) [GHSA-8rq6-5x45-6j98](https://github.com/advisories/GHSA-8rq6-5x45-6j98) | [NOFLY-2026-0040](advisories/npm/@mastra/daytona/NOFLY-2026-0040.json) |
| `@mastra/agent-builder` | npm | 1.0.42 | 2026-06-17 | [MAL-2026-5997](https://osv.dev/vulnerability/MAL-2026-5997) [GHSA-hj75-mc88-g6xc](https://github.com/advisories/GHSA-hj75-mc88-g6xc) | [NOFLY-2026-0036](advisories/npm/@mastra/agent-builder/NOFLY-2026-0036.json) |
| `@mastra/longmemeval` | npm | 1.0.50 | 2026-06-17 | [MAL-2026-6026](https://osv.dev/vulnerability/MAL-2026-6026) [GHSA-7x3v-wg29-8m8v](https://github.com/advisories/GHSA-7x3v-wg29-8m8v) | [NOFLY-2026-0037](advisories/npm/@mastra/longmemeval/NOFLY-2026-0037.json) |
| `@mastra/stagehand` | npm | 0.2.5 | 2026-06-17 | [MAL-2026-6037](https://osv.dev/vulnerability/MAL-2026-6037) [GHSA-x59w-qg4x-cmrx](https://github.com/advisories/GHSA-x59w-qg4x-cmrx) | [NOFLY-2026-0033](advisories/npm/@mastra/stagehand/NOFLY-2026-0033.json) |
| `@mastra/tavily` | npm | 1.0.3 | 2026-06-17 | [MAL-2026-6038](https://osv.dev/vulnerability/MAL-2026-6038) [GHSA-ph9m-rfv2-m2h6](https://github.com/advisories/GHSA-ph9m-rfv2-m2h6) | [NOFLY-2026-0034](advisories/npm/@mastra/tavily/NOFLY-2026-0034.json) |
| `@mastra/temporal` | npm | 0.1.14 | 2026-06-17 | [MAL-2026-6039](https://osv.dev/vulnerability/MAL-2026-6039) [GHSA-m6rq-qx37-q2jv](https://github.com/advisories/GHSA-m6rq-qx37-q2jv) | [NOFLY-2026-0035](advisories/npm/@mastra/temporal/NOFLY-2026-0035.json) |
| `@mastra/agent-browser` | npm | 0.3.2 | 2026-06-17 | [MAL-2026-5996](https://osv.dev/vulnerability/MAL-2026-5996) [GHSA-ph9v-3f5h-hg6p](https://github.com/advisories/GHSA-ph9v-3f5h-hg6p) | [NOFLY-2026-0032](advisories/npm/@mastra/agent-browser/NOFLY-2026-0032.json) |
| `@mastra/otel-exporter` | npm | 1.2.3 | 2026-06-17 | [MAL-2026-6031](https://osv.dev/vulnerability/MAL-2026-6031) [GHSA-2579-m2q3-5whx](https://github.com/advisories/GHSA-2579-m2q3-5whx) | [NOFLY-2026-0031](advisories/npm/@mastra/otel-exporter/NOFLY-2026-0031.json) |
| `@mastra/playground-ui` | npm | 33.0.1 | 2026-06-17 | [MAL-2026-6033](https://osv.dev/vulnerability/MAL-2026-6033) [GHSA-25cg-799c-2gpr](https://github.com/advisories/GHSA-25cg-799c-2gpr) | [NOFLY-2026-0030](advisories/npm/@mastra/playground-ui/NOFLY-2026-0030.json) |
| `@mastra/docker` | npm | 0.3.1 | 2026-06-17 | [MAL-2026-6019](https://osv.dev/vulnerability/MAL-2026-6019) [GHSA-vmr3-957g-5w95](https://github.com/advisories/GHSA-vmr3-957g-5w95) | [NOFLY-2026-0029](advisories/npm/@mastra/docker/NOFLY-2026-0029.json) |
| `@mastra/turbopuffer` | npm | 1.0.3 | 2026-06-17 | [MAL-2026-6040](https://osv.dev/vulnerability/MAL-2026-6040) [GHSA-jcv4-fvwf-3vg7](https://github.com/advisories/GHSA-jcv4-fvwf-3vg7) | [NOFLY-2026-0028](advisories/npm/@mastra/turbopuffer/NOFLY-2026-0028.json) |
| `@mastra/deployer-netlify` | npm | 1.1.20 | 2026-06-17 | [MAL-2026-6017](https://osv.dev/vulnerability/MAL-2026-6017) [GHSA-q697-64gp-6qq7](https://github.com/advisories/GHSA-q697-64gp-6qq7) | [NOFLY-2026-0027](advisories/npm/@mastra/deployer-netlify/NOFLY-2026-0027.json) |
| `@mastra/cursor` | npm | 0.2.1 | 2026-06-17 | [MAL-2026-6013](https://osv.dev/vulnerability/MAL-2026-6013) [GHSA-cp3h-358p-m8h2](https://github.com/advisories/GHSA-cp3h-358p-m8h2) | [NOFLY-2026-0026](advisories/npm/@mastra/cursor/NOFLY-2026-0026.json) |
| `@mastra/claude` | npm | 1.0.3 | 2026-06-17 | [MAL-2026-6006](https://osv.dev/vulnerability/MAL-2026-6006) [GHSA-jp56-69xj-c3rq](https://github.com/advisories/GHSA-jp56-69xj-c3rq) | [NOFLY-2026-0025](advisories/npm/@mastra/claude/NOFLY-2026-0025.json) |
| `@mastra/deployer-cloudflare` | npm | 1.1.44 | 2026-06-17 | [MAL-2026-6016](https://osv.dev/vulnerability/MAL-2026-6016) [GHSA-c93p-x3xh-cgpj](https://github.com/advisories/GHSA-c93p-x3xh-cgpj) | [NOFLY-2026-0024](advisories/npm/@mastra/deployer-cloudflare/NOFLY-2026-0024.json) |
| `@mastra/cloudflare` | npm | 1.4.2 | 2026-06-17 | [MAL-2026-6008](https://osv.dev/vulnerability/MAL-2026-6008) [GHSA-fx8h-6h58-674x](https://github.com/advisories/GHSA-fx8h-6h58-674x) | [NOFLY-2026-0023](advisories/npm/@mastra/cloudflare/NOFLY-2026-0023.json) |
| `@mastra/pinecone` | npm | 1.0.2 | 2026-06-17 | [MAL-2026-6032](https://osv.dev/vulnerability/MAL-2026-6032) [GHSA-f3jx-6rr7-6f5j](https://github.com/advisories/GHSA-f3jx-6rr7-6f5j) | [NOFLY-2026-0022](advisories/npm/@mastra/pinecone/NOFLY-2026-0022.json) |
| `@mastra/client-js` | npm | 1.24.1 | 2026-06-17 | [MAL-2026-6007](https://osv.dev/vulnerability/MAL-2026-6007) [GHSA-4jmq-h62h-xhgh](https://github.com/advisories/GHSA-4jmq-h62h-xhgh) | [NOFLY-2026-0020](advisories/npm/@mastra/client-js/NOFLY-2026-0020.json) |
| `@mastra/memory` | npm | 1.20.4 | 2026-06-17 | [MAL-2026-6028](https://osv.dev/vulnerability/MAL-2026-6028) [GHSA-69g6-344c-3qpm](https://github.com/advisories/GHSA-69g6-344c-3qpm) | [NOFLY-2026-0021](advisories/npm/@mastra/memory/NOFLY-2026-0021.json) |
| `@mastra/core` | npm | 1.42.1 | 2026-06-17 | [MAL-2026-6011](https://osv.dev/vulnerability/MAL-2026-6011) [GHSA-pp62-grrw-hvfp](https://github.com/advisories/GHSA-pp62-grrw-hvfp) | [NOFLY-2026-0017](advisories/npm/@mastra/core/NOFLY-2026-0017.json) |
| `@mastra/deployer` | npm | 1.42.1 | 2026-06-17 | [MAL-2026-6015](https://osv.dev/vulnerability/MAL-2026-6015) [GHSA-rjjh-j9jr-wg46](https://github.com/advisories/GHSA-rjjh-j9jr-wg46) | [NOFLY-2026-0018](advisories/npm/@mastra/deployer/NOFLY-2026-0018.json) |
| `create-mastra` | npm | 1.13.1 | 2026-06-17 | [MAL-2026-6050](https://osv.dev/vulnerability/MAL-2026-6050) [GHSA-jgwq-x2m5-mxhm](https://github.com/advisories/GHSA-jgwq-x2m5-mxhm) | [NOFLY-2026-0019](advisories/npm/create-mastra/NOFLY-2026-0019.json) |
| `@mastra/mcp` | npm | 1.10.1 | 2026-06-17 | [MAL-2026-5955](https://osv.dev/vulnerability/MAL-2026-5955) [GHSA-wfr8-6x4q-hpr3](https://github.com/advisories/GHSA-wfr8-6x4q-hpr3) | [NOFLY-2026-0015](advisories/npm/@mastra/mcp/NOFLY-2026-0015.json) |
| `@mastra/libsql` | npm | 1.13.1 | 2026-06-17 | [MAL-2026-5954](https://osv.dev/vulnerability/MAL-2026-5954) [GHSA-4755-6mgh-pjpw](https://github.com/advisories/GHSA-4755-6mgh-pjpw) | [NOFLY-2026-0014](advisories/npm/@mastra/libsql/NOFLY-2026-0014.json) |
| `mastra` | npm | 1.13.1 | 2026-06-17 | [MAL-2026-5965](https://osv.dev/vulnerability/MAL-2026-5965) [GHSA-mvf4-vg87-q9vm](https://github.com/advisories/GHSA-mvf4-vg87-q9vm) | [NOFLY-2026-0013](advisories/npm/mastra/NOFLY-2026-0013.json) |
| `mistralai` | PyPI | 2.4.6 | 2026-05-12 | [MAL-2026-3608](https://osv.dev/vulnerability/MAL-2026-3608) [GHSA-wx9m-wx4f-4cmg](https://github.com/advisories/GHSA-wx9m-wx4f-4cmg) | [NOFLY-2026-0005](advisories/PyPI/mistralai/NOFLY-2026-0005.json) |
| `litellm` | PyPI | 1.82.7, 1.82.8, 1.107.0 | 2026-03-24 | [MAL-2026-2144](https://osv.dev/vulnerability/MAL-2026-2144) [GHSA-5mg7-485q-xm76](https://github.com/advisories/GHSA-5mg7-485q-xm76) [PYSEC-2026-2](https://osv.dev/vulnerability/PYSEC-2026-2) | [NOFLY-2026-0002](advisories/PyPI/litellm/NOFLY-2026-0002.json) |
| `cline` | npm | 2.3.0 | 2026-02-19 | [MAL-2026-1380](https://osv.dev/vulnerability/MAL-2026-1380) [GHSA-9ppg-jx86-fqw7](https://github.com/advisories/GHSA-9ppg-jx86-fqw7) | [NOFLY-2026-0001](advisories/npm/cline/NOFLY-2026-0001.json) |
| `mcp-use` | npm | 1.4.2, 1.4.3 | 2025-11-24 | [MAL-2025-190923](https://osv.dev/vulnerability/MAL-2025-190923) | [NOFLY-2025-0007](advisories/npm/mcp-use/NOFLY-2025-0007.json) |
| `@posthog/agent` | npm | 1.24.1 | 2025-11-24 | [MAL-2025-190748](https://osv.dev/vulnerability/MAL-2025-190748) [GHSA-g483-gc2j-m258](https://github.com/advisories/GHSA-g483-gc2j-m258) | [NOFLY-2025-0003](advisories/npm/@posthog/agent/NOFLY-2025-0003.json) |

## Use it

All advisories are in one file, [`all.json`](all.json).

List the advisories for one package:

```sh
curl -sL https://raw.githubusercontent.com/nofly-org/agent-advisories/main/all.json \
  | jq -r '.[] | select(.affected[0].package.name == "axios") | "\(.id) \(.affected[0].versions // [] | join(", "))"'
```

List the MCP servers that shipped malicious releases:

```sh
curl -sL https://raw.githubusercontent.com/nofly-org/agent-advisories/main/all.json \
  | jq -r '.[] | select(.database_specific.category == "mcp-server") | .affected[0].package.name'
```

The upstream ids are in `aliases`, so OSV.dev and the scanners built on it flag the same versions in lockfiles.

If a listed version ran on a machine, treat that machine's credentials as exposed. Rotate them from a clean machine, remove the package, and pin a clean version in the agent config, for example `npx -y package@1.2.3` or `uvx package@1.2.3`.

To check a repo's agent configs, run `npx @nofly/agent check`. It looks up every MCP server they start on OSV.dev, which carries the upstream records listed here, and on the npm and PyPI registries.

## Categories

- `mcp-server`: MCP servers and the tools that install them.
- `skill-dependency`: packages that skills and agent configs install by name.
- `agent-framework`: agent frameworks, AI SDKs and coding agents.

## Contribute

Open a pull request that adds one file per affected package at `advisories/<ecosystem>/<package>/NOFLY-<year>-<number>.json`. Each file needs:

- at least one public source in `references`: an OSV MAL or GHSA record, a registry security notice, or the maintainer's own statement;
- the upstream ids in `aliases`;
- only the versions the source names.

Then run:

```sh
node scripts/validate.mjs
node scripts/index.mjs
```

To report a package without writing the file, open an issue with the source link.

## License

[CC BY 4.0](LICENSE). Maintained by [NoFly](https://www.nofly.ai/?utm_source=github&utm_medium=readme&utm_campaign=agent-advisories&utm_content=footer).
