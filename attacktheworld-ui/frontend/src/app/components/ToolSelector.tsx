import { Settings } from 'lucide-react';

interface ToolSelectorProps {
  availableTools: Record<string, boolean>;
  selectedTools: string[];
  onSelectionChange: (tools: string[]) => void;
}

export const TOOL_INFO: Record<string, { name: string; description: string }> = {
  spiderfoot: {
    name: 'SpiderFoot',
    description: 'Feed the existing SpiderFoot pipeline with the provided names, usernames, IPs, emails, and phones.',
  },
  sherlock: {
    name: 'Sherlock',
    description: 'Search the supplied usernames across supported public sites.',
  },
  maigret: {
    name: 'Maigret',
    description: 'Run the second-pass username sweep for broader profile coverage.',
  },
  sylva: {
    name: 'Sylva',
    description: 'Branch username hits into related profile intelligence.',
  },
  holehe: {
    name: 'Holehe',
    description: 'Check e-mail reuse across supported services.',
  },
  numspy: {
    name: 'NumSpy',
    description: 'Parse phone metadata and best-effort remote lookup details.',
  },
  nmap: {
    name: 'Nmap',
    description: 'Run the quick, deep, IPv6, and discovered-IP light network scans.',
  },
  theHarvester: {
    name: 'theHarvester',
    description: 'Harvest e-mails, hosts, and related records from the supplied domains.',
  },
  subfinder: {
    name: 'Subfinder',
    description: 'Perform passive subdomain expansion for in-scope domains.',
  },
  amass: {
    name: 'Amass',
    description: 'Run the deeper passive domain expansion mode.',
  },
  dig: {
    name: 'Dig',
    description: 'Resolve A, AAAA, MX, NS, and TXT records.',
  },
  webprobe: {
    name: 'Web Probe',
    description: 'Collect HTTP status, headers, redirects, and page titles.',
  },
  whois: {
    name: 'Whois',
    description: 'Query ownership and registration records for domains, IPs, subnets, and ASNs.',
  },
  metasploit: {
    name: 'Metasploit Search',
    description: 'Run search-only Metasploit lookups from observed service banners without executing any module.',
  },
  osm: {
    name: 'OSM',
    description: 'Run address lookups against OpenStreetMap Nominatim.',
  },
};

export const TOOL_ORDER = [
  'spiderfoot',
  'sherlock',
  'maigret',
  'sylva',
  'holehe',
  'numspy',
  'nmap',
  'theHarvester',
  'subfinder',
  'amass',
  'dig',
  'webprobe',
  'whois',
  'metasploit',
  'osm',
];

export function ToolSelector({
  availableTools,
  selectedTools,
  onSelectionChange,
}: ToolSelectorProps) {
  const toggleTool = (tool: string) => {
    if (selectedTools.includes(tool)) {
      onSelectionChange(selectedTools.filter((item) => item !== tool));
      return;
    }
    onSelectionChange([...selectedTools, tool]);
  };

  const selectAllAvailable = () => {
    onSelectionChange(TOOL_ORDER.filter((tool) => availableTools[tool] !== false));
  };

  return (
    <section className="bg-white dark:bg-gray-800 rounded-xl shadow-lg p-6 border border-gray-200 dark:border-gray-700">
      <div className="flex items-center justify-between gap-4 mb-4">
        <h2 className="text-xl font-semibold flex items-center gap-2 text-gray-900 dark:text-white">
          <Settings className="w-5 h-5 text-purple-500" />
          Select Pipelines
        </h2>
        <button
          type="button"
          onClick={selectAllAvailable}
          className="text-sm text-purple-600 hover:text-purple-700 dark:text-purple-300 dark:hover:text-purple-200"
        >
          Select available
        </button>
      </div>

      <div className="space-y-3">
        {TOOL_ORDER.map((tool) => {
          const info = TOOL_INFO[tool];
          const isAvailable = availableTools[tool];
          const isSelected = selectedTools.includes(tool);

          return (
            <label
              key={tool}
              className={`flex items-start gap-3 p-3 rounded-lg border transition-all cursor-pointer ${
                isAvailable === false
                  ? 'bg-gray-100 dark:bg-gray-900 border-gray-300 dark:border-gray-800 opacity-60 cursor-not-allowed'
                  : isSelected
                    ? 'bg-blue-50 dark:bg-blue-900/20 border-blue-300 dark:border-blue-700'
                    : 'bg-gray-50 dark:bg-gray-900/50 border-gray-200 dark:border-gray-700 hover:border-blue-300 dark:hover:border-blue-700'
              }`}
            >
              <input
                type="checkbox"
                checked={isSelected}
                disabled={isAvailable === false}
                onChange={() => toggleTool(tool)}
                className="mt-1 w-4 h-4 text-blue-600 bg-gray-100 border-gray-300 rounded focus:ring-blue-500 dark:bg-gray-700 dark:border-gray-600 disabled:opacity-50"
              />
              <div className="flex-1">
                <div className="flex items-center gap-2">
                  <span className="font-semibold text-gray-900 dark:text-white">{info.name}</span>
                  {isAvailable === false && (
                    <span className="text-xs px-2 py-0.5 rounded bg-red-100 dark:bg-red-900/30 text-red-600 dark:text-red-400">
                      Not installed
                    </span>
                  )}
                  {isAvailable !== false && (
                    <span className="text-xs px-2 py-0.5 rounded bg-green-100 dark:bg-green-900/30 text-green-600 dark:text-green-400">
                      Ready
                    </span>
                  )}
                </div>
                <p className="text-sm text-gray-600 dark:text-gray-400 mt-1">{info.description}</p>
              </div>
            </label>
          );
        })}
      </div>

      <p className="mt-4 text-sm text-gray-600 dark:text-gray-400">
        Selected: <span className="font-semibold">{selectedTools.length}</span> pipeline{selectedTools.length === 1 ? '' : 's'}
      </p>
    </section>
  );
}
