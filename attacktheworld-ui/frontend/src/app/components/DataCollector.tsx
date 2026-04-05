import { useEffect, useState } from 'react';
import { useTheme } from 'next-themes';
import {
  AlertCircle,
  CheckCircle,
  Loader2,
  Mail,
  MapPin,
  Moon,
  Network,
  Play,
  RefreshCw,
  Sun,
  User,
  Users,
  XCircle,
} from 'lucide-react';

import { ImageWithFallback } from './figma/ImageWithFallback';
import { ResultsDisplay } from './ResultsDisplay';
import { TOOL_INFO, TOOL_ORDER, ToolSelector } from './ToolSelector';
import type { ScanResponse } from '../types';

interface FormData {
  firstName: string[];
  lastName: string[];
  domains: string;
  usernames: string[];
  addresses: string[];
  licensePlates: string[];
  familyFirstNames: string[];
  familyLastNames: string[];
  familyRelationships: string[];
  ipv4Addresses: string;
  ipv6Addresses: string;
  hostnames: string;
  subnets: string;
  bitcoinAddresses: string;
  emails: string;
  phoneNumbers: string;
  asns: string;
}

interface ToolCheckResponse {
  tools: Record<string, boolean>;
  message: string;
}

const API_URL = import.meta.env.VITE_API_URL || '/api';
const DEFAULT_TOOLS = [...TOOL_ORDER];

function getRequestedRunFromUrl(): string {
  return new URLSearchParams(window.location.search).get('run')?.trim() || '';
}

export function DataCollector() {
  const { theme, setTheme } = useTheme();
  const [formData, setFormData] = useState<FormData>({
    firstName: [''],
    lastName: [''],
    domains: '',
    usernames: [''],
    addresses: [''],
    licensePlates: [''],
    familyFirstNames: [''],
    familyLastNames: [''],
    familyRelationships: [''],
    ipv4Addresses: '',
    ipv6Addresses: '',
    hostnames: '',
    subnets: '',
    bitcoinAddresses: '',
    emails: '',
    phoneNumbers: '',
    asns: '',
  });
  const [selectedTools, setSelectedTools] = useState<string[]>(DEFAULT_TOOLS);
  const [availableTools, setAvailableTools] = useState<Record<string, boolean>>({});
  const [backendStatus, setBackendStatus] = useState<'checking' | 'online' | 'offline'>('checking');
  const [isScanning, setIsScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [scanResults, setScanResults] = useState<ScanResponse | null>(null);
  const [latestRun, setLatestRun] = useState<ScanResponse | null>(null);
  const [requestedRun, setRequestedRun] = useState<string>(getRequestedRunFromUrl);

  useEffect(() => {
    void refreshBackendState();
  }, [requestedRun]);

  const refreshBackendState = async () => {
    setBackendStatus('checking');

    try {
      const healthResponse = await fetch(`${API_URL}/health`);
      if (!healthResponse.ok) {
        throw new Error('Health check failed');
      }

      setBackendStatus('online');

      const [toolResponse, latestRunResponse] = await Promise.allSettled([
        fetch(`${API_URL}/tools/check`),
        fetch(requestedRun ? `${API_URL}/runs/${encodeURIComponent(requestedRun)}` : `${API_URL}/runs/latest`),
      ]);

      if (toolResponse.status === 'fulfilled' && toolResponse.value.ok) {
        const data: ToolCheckResponse = await toolResponse.value.json();
        setAvailableTools(data.tools);
        setSelectedTools((current) => {
          const filtered = current.filter((tool) => data.tools[tool] !== false);
          return filtered.length ? filtered : TOOL_ORDER.filter((tool) => data.tools[tool] !== false);
        });
      }

      if (latestRunResponse.status === 'fulfilled') {
        if (latestRunResponse.value.ok) {
          const data: ScanResponse = await latestRunResponse.value.json();
          setLatestRun(data);
          setError(null);
        } else if (requestedRun) {
          setError(`Requested run was not found: ${requestedRun}`);
          const fallbackResponse = await fetch(`${API_URL}/runs/latest`);
          if (fallbackResponse.ok) {
            const data: ScanResponse = await fallbackResponse.json();
            setLatestRun(data);
          }
        }
      }
    } catch {
      setBackendStatus('offline');
    }
  };

  const handleArrayChange = (field: keyof FormData, index: number, value: string) => {
    setFormData((current) => {
      const values = [...(current[field] as string[])];
      values[index] = value;
      return { ...current, [field]: values };
    });
  };

  const addArrayField = (field: keyof FormData) => {
    setFormData((current) => ({
      ...current,
      [field]: [...(current[field] as string[]), ''],
    }));
  };

  const removeArrayField = (field: keyof FormData, index: number) => {
    setFormData((current) => {
      const values = [...(current[field] as string[])];
      values.splice(index, 1);
      if (!values.length) {
        values.push('');
      }
      return { ...current, [field]: values };
    });
  };

  const handleStringChange = (field: keyof FormData, value: string) => {
    setFormData((current) => ({ ...current, [field]: value }));
  };

  const runScan = async () => {
    if (backendStatus !== 'online') {
      setError('Backend server is offline. Refresh the backend status or restart the local service.');
      return;
    }

    if (!selectedTools.length) {
      setError('Select at least one pipeline before running a scan.');
      return;
    }

    setIsScanning(true);
    setError(null);
    setScanResults(null);

    try {
      const response = await fetch(`${API_URL}/scan`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          ...formData,
          selectedTools,
        }),
      });

      if (!response.ok) {
        const detail = await response.text();
        throw new Error(detail || `HTTP ${response.status}`);
      }

      const data: ScanResponse = await response.json();
      setScanResults(data);
      setLatestRun(data);
      setRequestedRun(data.scan_id);
      const currentPath = window.location.pathname || '/';
      window.history.replaceState({}, '', `${currentPath}?run=${encodeURIComponent(data.scan_id)}`);
    } catch (scanError) {
      setError(scanError instanceof Error ? scanError.message : 'Failed to run scan');
    } finally {
      setIsScanning(false);
    }
  };

  const selectedToolNames = selectedTools.map((tool) => TOOL_INFO[tool]?.name || tool).join(', ');

  return (
    <div className="min-h-screen bg-gradient-to-br from-blue-50 via-white to-cyan-100 dark:from-gray-900 dark:via-gray-950 dark:to-slate-900 transition-colors">
      <header className="border-b border-gray-200 dark:border-gray-700 bg-white/80 dark:bg-gray-950/75 backdrop-blur sticky top-0 z-10">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-4 flex items-center justify-between gap-4">
          <div className="flex items-center gap-4">
            <ImageWithFallback
              src="https://th.bing.com/th/id/OIP.cnNEfKUd9itN-Yg6k0yvowHaHr?w=168&h=180&c=7&r=0&o=7&dpr=1.7&pid=1.7&rm=3"
              alt="Shuckle mascot"
              className="w-12 h-12 rounded-full object-cover shadow-lg"
            />
            <div>
              <div className="flex items-center gap-3">
                <h1 className="text-2xl font-bold text-gray-900 dark:text-white">AttackTheWorld Local UI</h1>
                <span className="inline-flex items-center rounded-full bg-cyan-100 px-3 py-1 text-xs font-semibold text-cyan-800 dark:bg-cyan-900/40 dark:text-cyan-200">
                  attacktheworldv0.0.1.sh
                </span>
              </div>
              <p className="text-sm text-gray-600 dark:text-gray-400">Scan runs are created by the shell pipeline and summarized from intel_summary.txt</p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <div className="flex items-center gap-2 text-sm">
              {backendStatus === 'checking' && (
                <>
                  <Loader2 className="w-4 h-4 animate-spin text-gray-500" />
                  <span className="text-gray-600 dark:text-gray-400">Checking backend…</span>
                </>
              )}
              {backendStatus === 'online' && (
                <>
                  <CheckCircle className="w-4 h-4 text-green-500" />
                  <span className="text-green-600 dark:text-green-400">Backend online</span>
                </>
              )}
              {backendStatus === 'offline' && (
                <>
                  <XCircle className="w-4 h-4 text-red-500" />
                  <span className="text-red-600 dark:text-red-400">Backend offline</span>
                </>
              )}
            </div>

            <button
              type="button"
              onClick={() => void refreshBackendState()}
              className="p-2 rounded-lg bg-gray-100 dark:bg-gray-800 hover:bg-gray-200 dark:hover:bg-gray-700 transition-colors"
              aria-label="Refresh backend status"
            >
              <RefreshCw className="w-5 h-5 text-gray-700 dark:text-gray-200" />
            </button>

            <button
              type="button"
              onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
              className="p-2 rounded-lg bg-gray-100 dark:bg-gray-800 hover:bg-gray-200 dark:hover:bg-gray-700 transition-colors"
              aria-label="Toggle theme"
            >
              {theme === 'dark' ? (
                <Sun className="w-5 h-5 text-yellow-500" />
              ) : (
                <Moon className="w-5 h-5 text-gray-700" />
              )}
            </button>
          </div>
        </div>
      </header>

      <main className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8 space-y-6">
        {error && (
          <div className="bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 rounded-xl p-4 flex items-start gap-3">
            <AlertCircle className="w-5 h-5 text-red-500 mt-0.5" />
            <div>
              <h2 className="font-semibold text-red-900 dark:text-red-200">Error</h2>
              <p className="text-sm text-red-700 dark:text-red-300 whitespace-pre-wrap">{error}</p>
            </div>
          </div>
        )}

        <div className="grid xl:grid-cols-[minmax(0,2fr)_minmax(320px,1fr)] gap-6">
          <div className="space-y-6">
            <section className="bg-white dark:bg-gray-800 rounded-xl shadow-lg p-6 border border-gray-200 dark:border-gray-700">
              <h2 className="text-xl font-semibold mb-4 flex items-center gap-2 text-gray-900 dark:text-white">
                <User className="w-5 h-5 text-blue-500" />
                Personal Information
              </h2>
              <div className="space-y-4">
                {formData.firstName.map((_, index) => (
                  <div key={`person-${index}`} className="space-y-3 p-4 bg-gray-50 dark:bg-gray-900/50 rounded-lg">
                    <div className="flex items-center justify-between">
                      <span className="text-sm font-medium text-gray-700 dark:text-gray-300">Person {index + 1}</span>
                      {formData.firstName.length > 1 && (
                        <button
                          type="button"
                          onClick={() => {
                            removeArrayField('firstName', index);
                            removeArrayField('lastName', index);
                          }}
                          className="text-red-500 hover:text-red-700 text-sm"
                        >
                          Remove
                        </button>
                      )}
                    </div>
                    <div className="grid md:grid-cols-2 gap-3">
                      <input
                        type="text"
                        value={formData.firstName[index]}
                        onChange={(event) => handleArrayChange('firstName', index, event.target.value)}
                        className="w-full px-4 py-2 rounded-lg border border-gray-300 dark:border-gray-600 bg-white dark:bg-gray-800 text-gray-900 dark:text-white"
                        placeholder="First name"
                      />
                      <input
                        type="text"
                        value={formData.lastName[index]}
                        onChange={(event) => handleArrayChange('lastName', index, event.target.value)}
                        className="w-full px-4 py-2 rounded-lg border border-gray-300 dark:border-gray-600 bg-white dark:bg-gray-800 text-gray-900 dark:text-white"
                        placeholder="Last name"
                      />
                    </div>
                  </div>
                ))}
                <button
                  type="button"
                  onClick={() => {
                    addArrayField('firstName');
                    addArrayField('lastName');
                  }}
                  className="w-full py-2 px-4 bg-blue-500 hover:bg-blue-600 text-white rounded-lg transition-colors"
                >
                  + Add Person
                </button>
              </div>
            </section>

            <section className="bg-white dark:bg-gray-800 rounded-xl shadow-lg p-6 border border-gray-200 dark:border-gray-700">
              <h2 className="text-xl font-semibold mb-4 flex items-center gap-2 text-gray-900 dark:text-white">
                <User className="w-5 h-5 text-purple-500" />
                Account Information
              </h2>
              <div className="space-y-4">
                {formData.usernames.map((_, index) => (
                  <div key={`username-${index}`} className="space-y-3">
                    <div className="flex items-center justify-between">
                      <label className="block text-sm font-medium text-gray-700 dark:text-gray-300">Username {index + 1}</label>
                      {formData.usernames.length > 1 && (
                        <button
                          type="button"
                          onClick={() => removeArrayField('usernames', index)}
                          className="text-red-500 hover:text-red-700 text-sm"
                        >
                          Remove
                        </button>
                      )}
                    </div>
                    <input
                      type="text"
                      value={formData.usernames[index]}
                      onChange={(event) => handleArrayChange('usernames', index, event.target.value)}
                      className="w-full px-4 py-2 rounded-lg border border-gray-300 dark:border-gray-600 bg-white dark:bg-gray-800 text-gray-900 dark:text-white"
                      placeholder="Enter username"
                    />
                  </div>
                ))}
                <button
                  type="button"
                  onClick={() => addArrayField('usernames')}
                  className="w-full py-2 px-4 bg-purple-500 hover:bg-purple-600 text-white rounded-lg transition-colors"
                >
                  + Add Username
                </button>
              </div>
            </section>

            <section className="bg-white dark:bg-gray-800 rounded-xl shadow-lg p-6 border border-gray-200 dark:border-gray-700">
              <h2 className="text-xl font-semibold mb-4 flex items-center gap-2 text-gray-900 dark:text-white">
                <Network className="w-5 h-5 text-cyan-500" />
                Network Information
              </h2>
              <div className="grid md:grid-cols-2 gap-4">
                <div className="md:col-span-2">
                  <label className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">Domains</label>
                  <input
                    type="text"
                    value={formData.domains}
                    onChange={(event) => handleStringChange('domains', event.target.value)}
                    className="w-full px-4 py-2 rounded-lg border border-gray-300 dark:border-gray-600 bg-white dark:bg-gray-800 text-gray-900 dark:text-white"
                    placeholder="Space-separated domains"
                  />
                </div>
                <div>
                  <label className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">IPv4 Addresses</label>
                  <input
                    type="text"
                    value={formData.ipv4Addresses}
                    onChange={(event) => handleStringChange('ipv4Addresses', event.target.value)}
                    className="w-full px-4 py-2 rounded-lg border border-gray-300 dark:border-gray-600 bg-white dark:bg-gray-800 text-gray-900 dark:text-white"
                    placeholder="Space-separated"
                  />
                </div>
                <div>
                  <label className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">IPv6 Addresses</label>
                  <input
                    type="text"
                    value={formData.ipv6Addresses}
                    onChange={(event) => handleStringChange('ipv6Addresses', event.target.value)}
                    className="w-full px-4 py-2 rounded-lg border border-gray-300 dark:border-gray-600 bg-white dark:bg-gray-800 text-gray-900 dark:text-white"
                    placeholder="Space-separated"
                  />
                </div>
                <div>
                  <label className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">Hostnames / Sub-domains</label>
                  <input
                    type="text"
                    value={formData.hostnames}
                    onChange={(event) => handleStringChange('hostnames', event.target.value)}
                    className="w-full px-4 py-2 rounded-lg border border-gray-300 dark:border-gray-600 bg-white dark:bg-gray-800 text-gray-900 dark:text-white"
                    placeholder="Space-separated"
                  />
                </div>
                <div>
                  <label className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">Subnets</label>
                  <input
                    type="text"
                    value={formData.subnets}
                    onChange={(event) => handleStringChange('subnets', event.target.value)}
                    className="w-full px-4 py-2 rounded-lg border border-gray-300 dark:border-gray-600 bg-white dark:bg-gray-800 text-gray-900 dark:text-white"
                    placeholder="Space-separated"
                  />
                </div>
                <div className="md:col-span-2">
                  <label className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">Network ASNs</label>
                  <input
                    type="text"
                    value={formData.asns}
                    onChange={(event) => handleStringChange('asns', event.target.value)}
                    className="w-full px-4 py-2 rounded-lg border border-gray-300 dark:border-gray-600 bg-white dark:bg-gray-800 text-gray-900 dark:text-white"
                    placeholder="Space-separated"
                  />
                </div>
              </div>
            </section>

            <section className="bg-white dark:bg-gray-800 rounded-xl shadow-lg p-6 border border-gray-200 dark:border-gray-700">
              <h2 className="text-xl font-semibold mb-4 flex items-center gap-2 text-gray-900 dark:text-white">
                <MapPin className="w-5 h-5 text-green-500" />
                Location Information
              </h2>
              <div className="space-y-4">
                {formData.addresses.map((_, index) => (
                  <div key={`address-${index}`} className="space-y-3">
                    <div className="flex items-center justify-between">
                      <label className="block text-sm font-medium text-gray-700 dark:text-gray-300">Home Address {index + 1}</label>
                      {formData.addresses.length > 1 && (
                        <button
                          type="button"
                          onClick={() => removeArrayField('addresses', index)}
                          className="text-red-500 hover:text-red-700 text-sm"
                        >
                          Remove
                        </button>
                      )}
                    </div>
                    <input
                      type="text"
                      value={formData.addresses[index]}
                      onChange={(event) => handleArrayChange('addresses', index, event.target.value)}
                      className="w-full px-4 py-2 rounded-lg border border-gray-300 dark:border-gray-600 bg-white dark:bg-gray-800 text-gray-900 dark:text-white"
                      placeholder="Enter home address"
                    />
                  </div>
                ))}
                <button
                  type="button"
                  onClick={() => addArrayField('addresses')}
                  className="w-full py-2 px-4 bg-green-500 hover:bg-green-600 text-white rounded-lg transition-colors"
                >
                  + Add Address
                </button>

                <div className="pt-4 border-t border-gray-200 dark:border-gray-700 space-y-3">
                  {formData.licensePlates.map((_, index) => (
                    <div key={`plate-${index}`} className="space-y-2">
                      <div className="flex items-center justify-between">
                        <label className="block text-sm font-medium text-gray-700 dark:text-gray-300">License Plate {index + 1}</label>
                        {formData.licensePlates.length > 1 && (
                          <button
                            type="button"
                            onClick={() => removeArrayField('licensePlates', index)}
                            className="text-red-500 hover:text-red-700 text-sm"
                          >
                            Remove
                          </button>
                        )}
                      </div>
                      <input
                        type="text"
                        value={formData.licensePlates[index]}
                        onChange={(event) => handleArrayChange('licensePlates', index, event.target.value)}
                        className="w-full px-4 py-2 rounded-lg border border-gray-300 dark:border-gray-600 bg-white dark:bg-gray-800 text-gray-900 dark:text-white"
                        placeholder="Enter license plate number"
                      />
                    </div>
                  ))}
                  <button
                    type="button"
                    onClick={() => addArrayField('licensePlates')}
                    className="w-full py-2 px-4 bg-green-500 hover:bg-green-600 text-white rounded-lg transition-colors"
                  >
                    + Add License Plate
                  </button>
                </div>
              </div>
            </section>

            <section className="bg-white dark:bg-gray-800 rounded-xl shadow-lg p-6 border border-gray-200 dark:border-gray-700">
              <h2 className="text-xl font-semibold mb-4 flex items-center gap-2 text-gray-900 dark:text-white">
                <Users className="w-5 h-5 text-orange-500" />
                Family Information
              </h2>
              <div className="space-y-4">
                {formData.familyFirstNames.map((_, index) => (
                  <div key={`family-${index}`} className="space-y-3 p-4 bg-gray-50 dark:bg-gray-900/50 rounded-lg">
                    <div className="flex items-center justify-between">
                      <span className="text-sm font-medium text-gray-700 dark:text-gray-300">Family Member {index + 1}</span>
                      {formData.familyFirstNames.length > 1 && (
                        <button
                          type="button"
                          onClick={() => {
                            removeArrayField('familyFirstNames', index);
                            removeArrayField('familyLastNames', index);
                            removeArrayField('familyRelationships', index);
                          }}
                          className="text-red-500 hover:text-red-700 text-sm"
                        >
                          Remove
                        </button>
                      )}
                    </div>
                    <div className="grid md:grid-cols-3 gap-3">
                      <input
                        type="text"
                        value={formData.familyFirstNames[index]}
                        onChange={(event) => handleArrayChange('familyFirstNames', index, event.target.value)}
                        className="w-full px-4 py-2 rounded-lg border border-gray-300 dark:border-gray-600 bg-white dark:bg-gray-800 text-gray-900 dark:text-white"
                        placeholder="First name"
                      />
                      <input
                        type="text"
                        value={formData.familyLastNames[index]}
                        onChange={(event) => handleArrayChange('familyLastNames', index, event.target.value)}
                        className="w-full px-4 py-2 rounded-lg border border-gray-300 dark:border-gray-600 bg-white dark:bg-gray-800 text-gray-900 dark:text-white"
                        placeholder="Last name"
                      />
                      <input
                        type="text"
                        value={formData.familyRelationships[index]}
                        onChange={(event) => handleArrayChange('familyRelationships', index, event.target.value)}
                        className="w-full px-4 py-2 rounded-lg border border-gray-300 dark:border-gray-600 bg-white dark:bg-gray-800 text-gray-900 dark:text-white"
                        placeholder="Relationship"
                      />
                    </div>
                  </div>
                ))}
                <button
                  type="button"
                  onClick={() => {
                    addArrayField('familyFirstNames');
                    addArrayField('familyLastNames');
                    addArrayField('familyRelationships');
                  }}
                  className="w-full py-2 px-4 bg-orange-500 hover:bg-orange-600 text-white rounded-lg transition-colors"
                >
                  + Add Family Member
                </button>
              </div>
            </section>

            <section className="bg-white dark:bg-gray-800 rounded-xl shadow-lg p-6 border border-gray-200 dark:border-gray-700">
              <h2 className="text-xl font-semibold mb-4 flex items-center gap-2 text-gray-900 dark:text-white">
                <Mail className="w-5 h-5 text-pink-500" />
                Digital Assets & Contact
              </h2>
              <div className="grid md:grid-cols-2 gap-4">
                <div className="md:col-span-2">
                  <label className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">Bitcoin Addresses</label>
                  <input
                    type="text"
                    value={formData.bitcoinAddresses}
                    onChange={(event) => handleStringChange('bitcoinAddresses', event.target.value)}
                    className="w-full px-4 py-2 rounded-lg border border-gray-300 dark:border-gray-600 bg-white dark:bg-gray-800 text-gray-900 dark:text-white"
                    placeholder="Space-separated"
                  />
                </div>
                <div>
                  <label className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">E-mail Addresses</label>
                  <input
                    type="text"
                    value={formData.emails}
                    onChange={(event) => handleStringChange('emails', event.target.value)}
                    className="w-full px-4 py-2 rounded-lg border border-gray-300 dark:border-gray-600 bg-white dark:bg-gray-800 text-gray-900 dark:text-white"
                    placeholder="Space-separated"
                  />
                </div>
                <div>
                  <label className="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">Phone Numbers</label>
                  <input
                    type="text"
                    value={formData.phoneNumbers}
                    onChange={(event) => handleStringChange('phoneNumbers', event.target.value)}
                    className="w-full px-4 py-2 rounded-lg border border-gray-300 dark:border-gray-600 bg-white dark:bg-gray-800 text-gray-900 dark:text-white"
                    placeholder="US default or E.164"
                  />
                </div>
              </div>
            </section>
          </div>

          <div className="space-y-6">
            <ToolSelector
              availableTools={availableTools}
              selectedTools={selectedTools}
              onSelectionChange={setSelectedTools}
            />

            <section className="bg-white dark:bg-gray-800 rounded-xl shadow-lg p-6 border border-gray-200 dark:border-gray-700">
              <div className="flex items-start justify-between gap-4">
                <div>
                  <h2 className="text-xl font-semibold text-gray-900 dark:text-white">Ready to run</h2>
                  <p className="text-sm text-gray-600 dark:text-gray-400 mt-1">Selected pipelines: {selectedToolNames || 'none'}</p>
                  {requestedRun && (
                    <p className="text-sm text-cyan-700 dark:text-cyan-300 mt-2 break-all">Viewing run: {requestedRun}</p>
                  )}
                </div>
                <div className="text-right text-sm text-gray-600 dark:text-gray-400">
                  <div>Backend: {backendStatus}</div>
                  <div>Installed: {Object.values(availableTools).filter(Boolean).length}/{TOOL_ORDER.length}</div>
                </div>
              </div>

              <button
                type="button"
                onClick={runScan}
                disabled={isScanning || backendStatus !== 'online'}
                className="mt-6 w-full py-4 px-6 bg-gradient-to-r from-blue-500 to-cyan-600 hover:from-blue-600 hover:to-cyan-700 text-white rounded-xl shadow-lg font-semibold text-lg transition-all disabled:opacity-50 disabled:cursor-not-allowed flex items-center justify-center gap-3"
              >
                {isScanning ? (
                  <>
                    <Loader2 className="w-5 h-5 animate-spin" />
                    Running selected pipelines…
                  </>
                ) : (
                  <>
                    <Play className="w-5 h-5" />
                    Run {selectedTools.length} Pipeline{selectedTools.length === 1 ? '' : 's'}
                  </>
                )}
              </button>
            </section>
          </div>
        </div>

        {scanResults && <ResultsDisplay results={scanResults} title="Latest Scan" />}
        {!scanResults && latestRun && <ResultsDisplay results={latestRun} title="Most Recent Run" />}
      </main>
    </div>
  );
}
