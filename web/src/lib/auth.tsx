import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect } from 'react';
import { ApiError, get } from './api';
import type { Me, Scope } from './types';

export function useMe() {
  const qc = useQueryClient();
  useEffect(() => {
    const h = () => qc.setQueryData(['me'], null);
    window.addEventListener('asp:unauthorized', h);
    return () => window.removeEventListener('asp:unauthorized', h);
  }, [qc]);
  return useQuery<Me | null>({
    queryKey: ['me'],
    queryFn: async () => {
      try {
        return await get<Me>('/auth/me');
      } catch (e) {
        if (e instanceof ApiError && e.status === 401) return null;
        throw e;
      }
    },
    staleTime: 30_000,
    refetchOnWindowFocus: true,
    retry: false,
    // No answer is not "signed out": App shows that and this keeps trying.
    refetchInterval: (q) => (q.state.status === 'error' ? 5_000 : false),
  });
}

/** useCan tells whether the signed-in account has a permission at all. */
export function useCan() {
  const { data } = useMe();
  return (perm: string, min: Scope = 'own') => {
    if (!data) return false;
    if (data.account.isOwner) return true;
    const order: Scope[] = ['none', 'own', 'subtree', 'all'];
    const have = data.permissions[perm] ?? 'none';
    return order.indexOf(have) >= order.indexOf(min) && have !== 'none';
  };
}
