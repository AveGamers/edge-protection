import { BrowserRouter, Routes, Route, Navigate, useLocation } from "react-router";
import { AuthProvider, useAuth } from "./auth";
import { ModalProvider } from "./components/Modal";
import { Layout } from "./components/Layout";
import { FirewallProvider } from "./components/Firewall";
import { NodeSettings } from "./pages/NodeSettings";
import { WebSettings } from "./pages/WebSettings";
import { System } from "./pages/System";
import { Login } from "./pages/Login";
import { ForcePassword } from "./pages/ForcePassword";
import { Dashboard } from "./pages/Dashboard";
import { Filter } from "./pages/Filter";
import { Blocklist } from "./pages/Blocklist";
import { Tunnel } from "./pages/Tunnel";
import { Services } from "./pages/Services";
import { Monitoring } from "./pages/Monitoring";
import { Analysis } from "./pages/Analysis";
import { Proposals } from "./pages/Proposals";
import { Users } from "./pages/Users";
import { Protection } from "./pages/Protection";
import { OIDCSettings } from "./pages/OIDCSettings";
import { Audit } from "./pages/Audit";
import { Account } from "./pages/Account";
import { Alerts } from "./pages/Alerts";
import { Setup } from "./pages/Setup";
import { Spinner } from "./lib";
import { BrandingProvider } from "./branding";
import { Appearance } from "./pages/Appearance";
import { useT, I18nProvider } from "./i18n";

function Protected() {
  const t = useT();
  const { me, loading } = useAuth();
  const loc = useLocation();

  if (loading) return <Spinner label={t("Connecting…")} />;
  if (!me) return <Navigate to="/login" replace state={{ from: loc.pathname }} />;

  // A one-time password blocks everything until it is replaced. This is what
  // the first login should have prompted; enforcing it here means it cannot be
  // sidestepped by navigating to another route.
  if (me.mustChangePassword) return <ForcePassword />;

  // A fresh node opens the setup wizard instead of the overview until it is finished or skipped.
  if (me.setupPending && loc.pathname === "/") return <Navigate to="/setup" replace />;

  return (
    <Layout>
      <FirewallProvider>
      <Routes>
        <Route path="/" element={<Dashboard />} />
        <Route path="/filter" element={<Filter />} />
        <Route path="/blocklist" element={<Blocklist />} />
        <Route path="/services" element={<Services />} />
        <Route path="/tunnel" element={<Tunnel />} />
        <Route path="/protection" element={me.role === "admin" ? <Protection /> : <Navigate to="/" replace />} />
        <Route path="/monitoring" element={<Monitoring />} />
        <Route path="/analysis" element={<Analysis />} />
        <Route path="/proposals" element={<Proposals />} />
        <Route path="/account" element={<Account />} />
        <Route path="/users" element={me.role === "admin" ? <Users /> : <Navigate to="/" replace />} />
        <Route path="/oidc" element={me.role === "admin" ? <OIDCSettings /> : <Navigate to="/" replace />} />
        <Route path="/appearance" element={me.role === "admin" ? <Appearance /> : <Navigate to="/" replace />} />
        <Route path="/alerts" element={me.role === "admin" ? <Alerts /> : <Navigate to="/" replace />} />
        <Route path="/audit" element={me.role === "admin" ? <Audit /> : <Navigate to="/" replace />} />
        <Route path="/node" element={me.role === "admin" ? <NodeSettings /> : <Navigate to="/" replace />} />
        <Route path="/web" element={me.role === "admin" ? <WebSettings /> : <Navigate to="/" replace />} />
        <Route path="/setup" element={me.role === "admin" ? <Setup /> : <Navigate to="/" replace />} />
        <Route path="/system" element={me.role === "admin" ? <System /> : <Navigate to="/" replace />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
      </FirewallProvider>
    </Layout>
  );
}

function Root() {
  const { me, loading } = useAuth();
  return (
    <Routes>
      <Route path="/login" element={loading ? <Spinner /> : me && !me.mustChangePassword ? <Navigate to="/" replace /> : <Login />} />
      <Route path="/*" element={<Protected />} />
    </Routes>
  );
}

export function App() {
  return (
    <I18nProvider>
      <BrowserRouter>
        <ModalProvider>
          <BrandingProvider>
            <AuthProvider>
              <Root />
            </AuthProvider>
          </BrandingProvider>
        </ModalProvider>
      </BrowserRouter>
    </I18nProvider>
  );
}
