import { useState } from 'react';
import {
  ChevronDown,
  ChevronUp,
  CheckCircle,
  ExternalLink,
  FileText,
  FolderOpen,
  Terminal,
  XCircle,
  AlertCircle,
} from 'lucide-react';

import type { RunFile, ScanResponse, ToolResult } from '../types';

interface ResultsDisplayProps {
  results: ScanResponse;
  title?: string;
}

interface ObservedService {
  port: number;
  service: string;
  banner: string;
}

interface ExposureFinding {
  title: string;
  severity: 'high' | 'medium' | 'low';
  details: string[];
}

const statusClasses: Record<string, string> = {
  success: 'bg-green-50 dark:bg-green-900/20 border-green-200 dark:border-green-800',
  error: 'bg-red-50 dark:bg-red-900/20 border-red-200 dark:border-red-800',
  skipped: 'bg-yellow-50 dark:bg-yellow-900/20 border-yellow-200 dark:border-yellow-800',
};

const severityClasses: Record<ExposureFinding['severity'], string> = {
  high: 'bg-red-50 dark:bg-red-900/20 border-red-200 dark:border-red-800 text-red-700 dark:text-red-300',
  medium: 'bg-yellow-50 dark:bg-yellow-900/20 border-yellow-200 dark:border-yellow-800 text-yellow-700 dark:text-yellow-300',
  low: 'bg-blue-50 dark:bg-blue-900/20 border-blue-200 dark:border-blue-800 text-blue-700 dark:text-blue-300',
};

function getToolOutput(results: ScanResponse, toolName: string): string {
  return results.results
    .filter((tool) => tool.tool.toLowerCase() === toolName.toLowerCase())
    .map((tool) => tool.output)
    .join('\n');
}

function parseObservedServices(results: ScanResponse): ObservedService[] {
  const output = getToolOutput(results, 'nmap');
  const observed = new Map<string, ObservedService>();

  for (const line of output.split('\n')) {
    const match = line.trim().match(/^(\d+)\/tcp\s+open\s+(\S+)(?:\s+(.*))?$/i);
    if (!match) {
      continue;
    }

    const port = Number.parseInt(match[1], 10);
    const service = match[2];
    const banner = (match[3] || '').trim();
    const key = `${port}:${service}:${banner}`;
    observed.set(key, { port, service, banner });
  }

  return [...observed.values()].sort((left, right) => left.port - right.port);
}

function parseServerHeaders(results: ScanResponse): string[] {
  const output = getToolOutput(results, 'webprobe');
  const headers = new Set<string>();

  for (const line of output.split('\n')) {
    const match = line.match(/^(?:Server|server):\s+(.+)$/);
    if (match) {
      headers.add(match[1].trim());
    }
  }

  return [...headers].sort();
}

function buildExposureFindings(results: ScanResponse): {
  findings: ExposureFinding[];
  services: ObservedService[];
  cleartextCount: number;
  remoteAccessCount: number;
  observedProducts: string[];
} {
  const services = parseObservedServices(results);
  const cleartextPorts = new Set([21, 80, 110, 143]);
  const remoteAccessPorts = new Set([21, 22]);
  const mailPorts = new Set([110, 143]);
  const webPorts = new Set([80, 443]);
  const cleartextServices = services.filter((service) => cleartextPorts.has(service.port));
  const remoteAccessServices = services.filter((service) => remoteAccessPorts.has(service.port));
  const mailServices = services.filter((service) => mailPorts.has(service.port));
  const webServices = services.filter((service) => webPorts.has(service.port));
  const observedProducts = [...new Set([...services.map((service) => service.banner).filter(Boolean), ...parseServerHeaders(results)])];
  const findings: ExposureFinding[] = [];

  if (remoteAccessServices.length) {
    findings.push({
      title: 'Remote access services are exposed',
      severity: remoteAccessServices.some((service) => service.port === 21) ? 'high' : 'medium',
      details: [
        `Detected public remote-access services: ${remoteAccessServices.map((service) => `${service.port}/tcp ${service.service}`).join(', ')}.`,
        'Restrict these services to trusted IPs or VPN access where possible.',
        'Require strong authentication and review rate limiting or brute-force controls.',
      ],
    });
  }

  if (cleartextServices.length) {
    findings.push({
      title: 'Cleartext protocols need review',
      severity: 'high',
      details: [
        `Detected cleartext-capable services: ${cleartextServices.map((service) => `${service.port}/tcp ${service.service}`).join(', ')}.`,
        'Review whether these endpoints force TLS or redirect immediately to encrypted equivalents.',
        'If these services are internet-facing, verify that plaintext authentication is disabled.',
      ],
    });
  }

  if (mailServices.length) {
    findings.push({
      title: 'Mail retrieval services are reachable',
      severity: 'medium',
      details: [
        `Detected mail services: ${mailServices.map((service) => `${service.port}/tcp ${service.service}`).join(', ')}.`,
        'Confirm POP3/IMAP access is intentional and limited to encrypted transport.',
        'Review mailbox authentication policy, MFA coverage, and brute-force protections.',
      ],
    });
  }

  if (webServices.length) {
    findings.push({
      title: 'Public web stack is reachable',
      severity: 'medium',
      details: [
        `Detected web services: ${webServices.map((service) => `${service.port}/tcp ${service.service}`).join(', ')}.`,
        observedProducts.length
          ? `Observed product banners: ${observedProducts.join(', ')}.`
          : 'Product headers or banners were not clearly identified from the current run.',
        'Review vendor advisories and patch levels for the detected web stack and supporting TLS components.',
      ],
    });
  }

  if (observedProducts.length) {
    findings.push({
      title: 'Service fingerprinting data is visible',
      severity: 'low',
      details: [
        `Observed products and headers: ${observedProducts.join(', ')}.`,
        'This does not prove a vulnerability, but it does reduce uncertainty for an attacker.',
        'Minimize unnecessary banner disclosure and keep exposed services fully patched.',
      ],
    });
  }

  if (!findings.length) {
    findings.push({
      title: 'No exposure findings were parsed from the current run',
      severity: 'low',
      details: [
        'The review did not find enough service data in the current tool output to build an exposure summary.',
        'Run or expand nmap and web probe stages if you want a stronger defensive review.',
      ],
    });
  }

  return {
    findings,
    services,
    cleartextCount: cleartextServices.length,
    remoteAccessCount: remoteAccessServices.length,
    observedProducts,
  };
}

function StatusIcon({ status }: { status: string }) {
  if (status === 'success') {
    return <CheckCircle className="w-5 h-5 text-green-500" />;
  }
  if (status === 'error') {
    return <XCircle className="w-5 h-5 text-red-500" />;
  }
  return <AlertCircle className="w-5 h-5 text-yellow-500" />;
}

function FileLinks({ files }: { files: RunFile[] }) {
  if (!files.length) {
    return <p className="text-sm text-gray-500 dark:text-gray-400">No files available.</p>;
  }

  return (
    <div className="grid sm:grid-cols-2 gap-2">
      {files.map((file) => (
        <a
          key={file.url}
          href={file.url}
          target="_blank"
          rel="noreferrer"
          className="inline-flex items-center gap-2 text-sm px-3 py-2 rounded-lg bg-gray-100 dark:bg-gray-900 text-gray-700 dark:text-gray-200 hover:bg-gray-200 dark:hover:bg-gray-800"
        >
          <FileText className="w-4 h-4" />
          <span className="truncate">{file.name}</span>
          <ExternalLink className="w-3.5 h-3.5 ml-auto" />
        </a>
      ))}
    </div>
  );
}

function ToolPanel({ tool }: { tool: ToolResult }) {
  const [open, setOpen] = useState(false);

  return (
    <div
      className={`rounded-xl border ${statusClasses[tool.status] || 'bg-gray-50 dark:bg-gray-900/20 border-gray-200 dark:border-gray-800'}`}
    >
      <button
        type="button"
        onClick={() => setOpen((current) => !current)}
        className="w-full px-4 py-3 flex items-center justify-between gap-4"
      >
        <div className="flex items-center gap-3 text-left">
          <StatusIcon status={tool.status} />
          <div>
            <div className="font-semibold text-gray-900 dark:text-white">{tool.tool}</div>
            <div className="text-sm text-gray-600 dark:text-gray-400">
              {tool.error || (tool.status === 'success' ? `${tool.files.length} file${tool.files.length === 1 ? '' : 's'} captured` : tool.output)}
            </div>
          </div>
        </div>
        {open ? (
          <ChevronUp className="w-5 h-5 text-gray-500" />
        ) : (
          <ChevronDown className="w-5 h-5 text-gray-500" />
        )}
      </button>
      {open && (
        <div className="px-4 pb-4 space-y-3">
          <FileLinks files={tool.files} />
          <div className="bg-gray-900 dark:bg-black rounded-xl p-4 overflow-x-auto">
            <pre className="text-sm text-green-400 whitespace-pre-wrap font-mono">
              {tool.output || tool.error || 'No output captured.'}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
}

export function ResultsDisplay({ results, title = 'Run Results' }: ResultsDisplayProps) {
  const [showTranscript, setShowTranscript] = useState(false);
  const [showExposureReview, setShowExposureReview] = useState(false);
  const successCount = results.results.filter((item) => item.status === 'success').length;
  const skippedCount = results.results.filter((item) => item.status === 'skipped').length;
  const errorCount = results.results.filter((item) => item.status === 'error').length;
  const exposureReview = buildExposureFindings(results);
  const exportResults = () => {
    const blob = new Blob([JSON.stringify(results, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `${results.scan_id}.json`;
    anchor.click();
    URL.revokeObjectURL(url);
  };

  return (
    <section className="bg-white dark:bg-gray-800 rounded-xl shadow-lg p-6 border border-gray-200 dark:border-gray-700 space-y-6">
      <div>
        <h2 className="text-2xl font-semibold text-gray-900 dark:text-white">{title}</h2>
        <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-sm text-gray-600 dark:text-gray-400">
          <span>Run ID: {results.scan_id}</span>
          <span>{new Date(results.timestamp).toLocaleString()}</span>
          <span className="break-all">Output: {results.output_dir}</span>
        </div>
      </div>

      <div className="grid md:grid-cols-3 gap-4 text-center">
        <div className="rounded-xl bg-green-50 dark:bg-green-900/20 border border-green-200 dark:border-green-800 p-4">
          <div className="text-3xl font-bold text-green-600 dark:text-green-400">{successCount}</div>
          <div className="text-sm text-gray-600 dark:text-gray-400">Successful</div>
        </div>
        <div className="rounded-xl bg-yellow-50 dark:bg-yellow-900/20 border border-yellow-200 dark:border-yellow-800 p-4">
          <div className="text-3xl font-bold text-yellow-600 dark:text-yellow-400">{skippedCount}</div>
          <div className="text-sm text-gray-600 dark:text-gray-400">Skipped</div>
        </div>
        <div className="rounded-xl bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 p-4">
          <div className="text-3xl font-bold text-red-600 dark:text-red-400">{errorCount}</div>
          <div className="text-sm text-gray-600 dark:text-gray-400">Errors</div>
        </div>
      </div>

      <div className="space-y-3">
        <div>
          <h3 className="text-lg font-semibold text-gray-900 dark:text-white mb-2">Intel Summary</h3>
          <div className="bg-gray-900 dark:bg-black rounded-xl p-4 overflow-x-auto">
            <pre className="text-sm text-green-400 whitespace-pre-wrap font-mono">{results.summary}</pre>
          </div>
        </div>

        <div>
          <h3 className="text-lg font-semibold text-gray-900 dark:text-white mb-2">Key Files</h3>
          <FileLinks files={results.files} />
        </div>

        <div>
          <h3 className="text-lg font-semibold text-gray-900 dark:text-white mb-2">Indicator Lists</h3>
          <FileLinks files={results.list_files} />
        </div>
      </div>

      <div className="space-y-4">
        <div className="flex items-center justify-between gap-4">
          <h3 className="text-lg font-semibold text-gray-900 dark:text-white">Tool Results</h3>
          <button
            type="button"
            onClick={exportResults}
            className="px-4 py-2 bg-gray-100 dark:bg-gray-700 hover:bg-gray-200 dark:hover:bg-gray-600 text-gray-900 dark:text-white rounded-lg text-sm font-medium transition-colors"
          >
            Export Results
          </button>
        </div>
        {results.results.map((tool) => (
          <ToolPanel key={tool.tool} tool={tool} />
        ))}
      </div>

      <div className="rounded-xl border border-gray-200 dark:border-gray-700 overflow-hidden">
        <button
          type="button"
          onClick={() => setShowTranscript((current) => !current)}
          className="w-full px-4 py-3 flex items-center justify-between bg-gray-50 dark:bg-gray-900/50"
        >
          <span className="flex items-center gap-2 font-semibold text-gray-900 dark:text-white">
            <Terminal className="w-5 h-5 text-cyan-500" />
            Console Transcript
          </span>
          {showTranscript ? (
            <ChevronUp className="w-5 h-5 text-gray-500" />
          ) : (
            <ChevronDown className="w-5 h-5 text-gray-500" />
          )}
        </button>
        {showTranscript && (
          <div className="bg-gray-900 dark:bg-black p-4 overflow-x-auto">
            <pre className="text-sm text-cyan-300 whitespace-pre-wrap font-mono">
              {results.stdout || results.stderr || 'No console output captured.'}
            </pre>
          </div>
        )}
      </div>

      <div className="rounded-xl border border-gray-200 dark:border-gray-700 overflow-hidden">
        <button
          type="button"
          onClick={() => setShowExposureReview((current) => !current)}
          className="w-full px-4 py-3 flex items-center justify-between bg-gray-50 dark:bg-gray-900/50"
        >
          <span className="flex items-center gap-2 font-semibold text-gray-900 dark:text-white">
            <AlertCircle className="w-5 h-5 text-amber-500" />
            Review Exposure
          </span>
          {showExposureReview ? (
            <ChevronUp className="w-5 h-5 text-gray-500" />
          ) : (
            <ChevronDown className="w-5 h-5 text-gray-500" />
          )}
        </button>
        {showExposureReview && (
          <div className="p-4 space-y-4 bg-white dark:bg-gray-800">
            <div className="grid md:grid-cols-4 gap-4 text-center">
              <div className="rounded-xl bg-gray-50 dark:bg-gray-900/50 border border-gray-200 dark:border-gray-700 p-4">
                <div className="text-3xl font-bold text-gray-900 dark:text-white">{exposureReview.services.length}</div>
                <div className="text-sm text-gray-600 dark:text-gray-400">Open TCP Services</div>
              </div>
              <div className="rounded-xl bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 p-4">
                <div className="text-3xl font-bold text-red-600 dark:text-red-400">{exposureReview.cleartextCount}</div>
                <div className="text-sm text-gray-600 dark:text-gray-400">Cleartext Services</div>
              </div>
              <div className="rounded-xl bg-yellow-50 dark:bg-yellow-900/20 border border-yellow-200 dark:border-yellow-800 p-4">
                <div className="text-3xl font-bold text-yellow-600 dark:text-yellow-400">{exposureReview.remoteAccessCount}</div>
                <div className="text-sm text-gray-600 dark:text-gray-400">Remote Access Services</div>
              </div>
              <div className="rounded-xl bg-blue-50 dark:bg-blue-900/20 border border-blue-200 dark:border-blue-800 p-4">
                <div className="text-3xl font-bold text-blue-600 dark:text-blue-400">{exposureReview.observedProducts.length}</div>
                <div className="text-sm text-gray-600 dark:text-gray-400">Observed Products</div>
              </div>
            </div>

            <div className="space-y-3">
              {exposureReview.findings.map((finding) => (
                <div
                  key={finding.title}
                  className={`rounded-xl border p-4 ${severityClasses[finding.severity]}`}
                >
                  <div className="flex items-center justify-between gap-3">
                    <h4 className="font-semibold">{finding.title}</h4>
                    <span className="text-xs uppercase tracking-wide font-semibold">{finding.severity}</span>
                  </div>
                  <div className="mt-3 space-y-2 text-sm">
                    {finding.details.map((detail) => (
                      <p key={detail}>{detail}</p>
                    ))}
                  </div>
                </div>
              ))}
            </div>

            <p className="text-sm text-gray-600 dark:text-gray-400">
              This is a defensive review based on the current run output. It highlights exposed services and hardening priorities; it does not search exploit modules.
            </p>
          </div>
        )}
      </div>

      <div className="text-sm text-gray-600 dark:text-gray-400 flex items-center gap-2">
        <FolderOpen className="w-4 h-4" />
        This view is driven by the run directory generated by attacktheworldv0.0.1.sh.
      </div>
    </section>
  );
}
