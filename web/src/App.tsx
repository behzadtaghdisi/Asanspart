import { Center, Loader } from '@mantine/core';
import { Suspense } from 'react';
import { Navigate, Route, Routes, useLocation } from 'react-router';
import { Layout } from './components/Layout';
import { ErrorBoundary, NoConnection } from './components/Trouble';
import { useMe } from './lib/auth';
import { page } from './lib/page';
import { Login } from './pages/Login';

const Dashboard = page(() => import('./pages/Dashboard'));
const Users = page(() => import('./pages/Users'));
const Groups = page(() => import('./pages/Groups'));
const Plans = page(() => import('./pages/Plans'));
const Nodes = page(() => import('./pages/Nodes'));
const Profiles = page(() => import('./pages/Profiles'));
const Hosts = page(() => import('./pages/Hosts'));
const Admins = page(() => import('./pages/Admins'));
const Roles = page(() => import('./pages/Roles'));
const Audit = page(() => import('./pages/Audit'));
const Account = page(() => import('./pages/Account'));
const Outbounds = page(() => import('./pages/Outbounds'));
const Routing = page(() => import('./pages/Routing'));
const Certificates = page(() => import('./pages/Certificates'));
const Bot = page(() => import('./pages/Bot'));
const ApiDocs = page(() => import('./pages/ApiDocs'));
const Backup = page(() => import('./pages/Backup'));
const SubSettings = page(() => import('./pages/SubSettings'));

function Spinner() {
  return (
    <Center h="60vh">
      <Loader type="dots" />
    </Center>
  );
}

export function App() {
  const me = useMe();
  const loc = useLocation();
  if (me.isPending) return <Spinner />;
  if (me.data === undefined) return <NoConnection error={me.error} retry={() => me.refetch()} busy={me.isFetching} />;
  if (!me.data) return <Login />;
  return (
    <Layout>
      <ErrorBoundary key={loc.pathname}>
        <Suspense fallback={<Spinner />}>
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/users" element={<Users />} />
            <Route path="/groups" element={<Groups />} />
            <Route path="/plans" element={<Plans />} />
            <Route path="/nodes" element={<Nodes />} />
            <Route path="/profiles" element={<Profiles />} />
            <Route path="/hosts" element={<Hosts />} />
            <Route path="/admins" element={<Admins />} />
            <Route path="/roles" element={<Roles />} />
            <Route path="/audit" element={<Audit />} />
            <Route path="/account" element={<Account />} />
            <Route path="/outbounds" element={<Outbounds />} />
            <Route path="/routing" element={<Routing />} />
            <Route path="/certificates" element={<Certificates />} />
            <Route path="/bot" element={<Bot />} />
            <Route path="/api-docs" element={<ApiDocs />} />
            <Route path="/backup" element={<Backup />} />
            <Route path="/settings/subscription" element={<SubSettings />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </Suspense>
      </ErrorBoundary>
    </Layout>
  );
}
