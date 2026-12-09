import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider } from './lib/authContext';
import { AgentsPage } from './pages/AgentsPage';
import { ApprovalsPage } from './pages/ApprovalsPage';
import { AuditPage } from './pages/AuditPage';
import { AuthPage } from './pages/AuthPage';
import { DashboardPage } from './pages/DashboardPage';
import { DelegationsPage } from './pages/DelegationsPage';
import { IntroPage } from './pages/IntroPage';
import { LandingPage } from './pages/LandingPage';
import { PolicyPage } from './pages/PolicyPage';
import { RuntimePage } from './pages/RuntimePage';

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/" element={<Navigate to="/intro" replace />} />
          <Route path="/intro" element={<IntroPage />} />
          <Route path="/home" element={<LandingPage />} />
          <Route path="/app" element={<DashboardPage />} />
          <Route path="/app/auth" element={<AuthPage />} />
          <Route path="/app/agents" element={<AgentsPage />} />
          <Route path="/app/delegations" element={<DelegationsPage />} />
          <Route path="/app/policy" element={<PolicyPage />} />
          <Route path="/app/approvals" element={<ApprovalsPage />} />
          <Route path="/app/runtime" element={<RuntimePage />} />
          <Route path="/app/audit" element={<AuditPage />} />
          <Route path="*" element={<Navigate to="/home" replace />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}
