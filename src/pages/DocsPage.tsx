import { useRef } from 'react';
import {
  Breadcrumb,
  Breadcrumbs,
  Card,
  PageHeader,
  Prose,
  TableOfContents,
} from '@capra/core';

export function DocsPage() {
  const contentRef = useRef<HTMLDivElement | null>(null);

  return (
    <div className="dns-page">
      <PageHeader
        breadcrumbs={
          <Breadcrumbs>
            <Breadcrumb>Cribl DNSStream</Breadcrumb>
            <Breadcrumb>Documentation</Breadcrumb>
          </Breadcrumbs>
        }
      />

      <div className="dns-page-body">
        <div className="dns-doc-layout">
          <Card className="dns-card dns-doc-card">
            <Card.Content>
              <div ref={contentRef}>
                <Prose>
                  <h1>Cribl DNSStream Documentation</h1>
                  <p>
                    Cribl DNSStream provides operational health, resolution performance, and
                    threat-hunting visibility over DNS packet captures normalized into{' '}
                    <strong>OCSF Network Activity (Category 4) — DNS Activity (Class 4003)</strong>{' '}
                    and stored in Cribl Lake.
                  </p>

                  <h2 id="ocsf-schema">OCSF 4003 Schema Mapping</h2>
                  <p>
                    By default, DNSStream queries the <code>dnscap</code> Cribl Lake dataset using
                    <code>category_uid == 4 and class_uid == 4003</code>. Both paired query/response
                    events (<code>activity_id == 1</code> / <code>400301</code> and{' '}
                    <code>activity_id == 2</code> / <code>400302</code>) are correlated natively in
                    Cribl Search KQL.
                  </p>
                  <ul>
                    <li>
                      <strong>Query fields</strong>: <code>query.hostname</code>,{' '}
                      <code>query.type</code>, <code>query.class</code>,{' '}
                      <code>query.opcode_id</code>, <code>query.packet_uid</code>
                    </li>
                    <li>
                      <strong>Response fields</strong>: <code>rcode</code>, <code>rcode_id</code>,{' '}
                      <code>answers[].rdata</code>
                    </li>
                    <li>
                      <strong>Latency timestamps</strong>: <code>query_time</code> and{' '}
                      <code>response_time</code> (epoch milliseconds; <code>0</code> on the event
                      leg that lacks the timestamp)
                    </li>
                    <li>
                      <strong>Network &amp; transport</strong>: <code>src_endpoint.ip/port</code>,{' '}
                      <code>dst_endpoint.ip/port</code>, <code>connection_info.protocol_name</code>{' '}
                      (UDP/TCP), <code>connection_info.protocol_ver_id</code> (IPv4/IPv6)
                    </li>
                    <li>
                      <strong>Sensor metadata</strong>: <code>metadata.product.uid</code>,{' '}
                      <code>unmapped.observation_leg</code>,{' '}
                      <code>unmapped.capture_interface</code>
                    </li>
                  </ul>

                  <h2 id="health-metrics">Health &amp; Performance Methodology</h2>
                  <h3 id="rtt-pairing">Paired RTT Latency Calculation</h3>
                  <p>
                    Because wire captures emit separate query and response events, DNSStream pairs
                    events in KQL by <code>(query.packet_uid, src_endpoint.ip, src_endpoint.port, query.hostname)</code>{' '}
                    and computes exact transaction RTT as{' '}
                    <code>maxif(response_time, response_time &gt; 0) - minif(query_time, query_time &gt; 0)</code>.
                    Zero-valued placeholder timestamps (the leg each event does not carry) are
                    excluded so raw epoch values are never mistaken for round-trip times. From these
                    paired transactions, P50, P95, P99, average, and maximum latencies are calculated
                    overall, over time, and per resolver.
                  </p>

                  <h3 id="unanswered-and-tcp">Unanswered Queries &amp; TCP Fallback</h3>
                  <p>
                    Any transaction with a query event (<code>activity_id == 1</code>) and zero
                    matching responses inside the window is flagged as an unanswered query, helping
                    pinpoint upstream timeouts, packet loss, or firewall drops. Elevated TCP DNS
                    ratios highlight oversized responses (for example large multi-record TXT or
                    DNSSEC responses exceeding UDP MTU) or zone transfer attempts.
                  </p>

                  <h2 id="security-detections">Security &amp; Threat Detections</h2>
                  <h3 id="nxdomain-dga">High NXDomain &amp; DGA Entropy Analysis</h3>
                  <p>
                    DNSStream evaluates every observed hostname&apos;s subdomain prefix using
                    Shannon entropy (bits per character), digit ratio, and maximum label length.
                    Elevated NXDomain rates combined with high-entropy or random-numbered labels
                    indicate potential Domain Generation Algorithms (DGA), misconfigured workloads,
                    or active host discovery sweeps.
                  </p>

                  <h3 id="subdomain-enum">Subdomain Enumeration &amp; Burst Zones</h3>
                  <p>
                    Hostnames are grouped by parent zone to count unique subdomains and low-frequency
                    (single-hit) lookups. Zones with many unique single-hit subdomains and high
                    NXDomain ratios are surfaced immediately for analyst review.
                  </p>

                  <h3 id="tunneling-txt">DNS Tunneling &amp; Oversized TXT Payloads</h3>
                  <p>
                    Domains generating high volumes of <code>TXT</code> queries, large multi-answer
                    responses, long FQDNs, or repeated TCP fallback are surfaced as tunneling and
                    data-exfiltration candidates.
                  </p>

                  <h3 id="recon-and-hygiene">WPAD / AD Recon &amp; Resolver Hygiene</h3>
                  <p>
                    Unresolved <code>wpad.*</code> or <code>isatap.*</code> lookups expose endpoints
                    to WPAD MITM proxy hijacking. Additionally, configuring an{' '}
                    <strong>Approved DNS Resolver</strong> list in Settings immediately flags any
                    client communicating with unauthorized or shadow DNS resolvers.
                  </p>

                  <h2 id="required-permissions">Required Cribl API Policies</h2>
                  <p>
                    Under <code>policiesOnly</code> (Strict mode), DNSStream declares only the
                    read/query Search API permissions it needs in <code>config/policies.yml</code>:
                  </p>
                  <ul>
                    <li>
                      <code>GET, POST /m/default_search/search/jobs</code> — submit Search jobs
                    </li>
                    <li>
                      <code>GET, POST /m/default_search/search/jobs/*</code> — poll status, fetch
                      NDJSON results, and cancel aborted jobs
                    </li>
                    <li>
                      <code>GET /m/default_search/search/datasets</code> &amp;{' '}
                      <code>/m/default_search/search/datasets/*</code> — discover available datasets
                      in Settings
                    </li>
                  </ul>
                </Prose>
              </div>
            </Card.Content>
          </Card>

          <aside className="dns-doc-toc">
            <TableOfContents contentRef={contentRef} startingLevel={2} endingLevel={3} />
          </aside>
        </div>
      </div>
    </div>
  );
}
