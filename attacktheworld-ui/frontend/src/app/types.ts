export interface RunFile {
  name: string;
  url: string;
}

export interface ToolResult {
  tool: string;
  status: string;
  output: string;
  error?: string | null;
  duration: number;
  files: RunFile[];
}

export interface ScanResponse {
  scan_id: string;
  timestamp: string;
  output_dir: string;
  summary: string;
  stdout: string;
  stderr: string;
  files: RunFile[];
  list_files: RunFile[];
  results: ToolResult[];
}
