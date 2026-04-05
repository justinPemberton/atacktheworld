import { ThemeProvider } from 'next-themes';

import { DataCollector } from './components/DataCollector';

export default function App() {
  return (
    <ThemeProvider attribute="class" defaultTheme="system" enableSystem>
      <DataCollector />
    </ThemeProvider>
  );
}
