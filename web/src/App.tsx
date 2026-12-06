import { Center, Loader } from '@mantine/core';
import { lazy, Suspense } from 'react';
import { Navigate, Route, Routes } from 'react-router';
import { Layout } from './components/Layout';
import { useMe } from './lib/auth';
import { Login } from './pages/Login';

const Dashboard = lazy(() => import('./pages/Dashboard'));
const Users = lazy(() => import('./pages/Users'));
const Groups = lazy(() => import('./pages/Groups'));
const Plans = lazy(() => import('./pages/Plans'));
const Nodes = lazy(() => import('./pages/Nodes'));
const Profiles = lazy(() => import('./pages/Profiles'));
const Hosts = lazy(() => import('./pages/Hosts'));
const Admins = lazy(() => import('./pages/Admins'));
const Roles = lazy(() => import('./pages/Roles'));
const Audit = lazy(() => import('./pages/Audit'));
const Account = lazy(() => import('./pages/Account'));
const Outbounds = lazy(() => import('./pages/Outbounds'));
const Routing = lazy(() => import('./pages/Routing'));
const Certificates = lazy(() => import('./pages/Certificates'));
const Bot = lazy(() => import('./pages/Bot'));
const ApiDocs = lazy(() => import('./pages/ApiDocs'));
const Backup = lazy(() => import('./pages/Backup'));
const SubSettings = lazy(() => import('./pages/SubSettings'));

function Spinner() {
  return (
    <Center h="60vh">
      <Loader type="dots" />
    </Center>
  );
}

export function App() {
  const me = useMe();
  if (me.isPending) return <Spinner />;
  if (!me.data) return <Login />;
  return (
    <Layout>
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
    </Layout>
  );
}
