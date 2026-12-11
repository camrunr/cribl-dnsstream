import { useMemo } from 'react';
import { SelectPillter } from '@capra/core';
import { useDnsApp } from '../context/DnsAppContext';
import { ALL_RESOLVERS } from '../services/dnsQueries';

export function ResolverFilterControl() {
  const { resolverFilter, setResolverFilter, knownResolvers, settings } = useDnsApp();

  const options = useMemo(() => {
    const opts = [{ label: 'All resolvers', value: ALL_RESOLVERS }];
    const seen = new Set<string>([ALL_RESOLVERS]);
    // Known list first (traffic order), then approved resolvers from settings,
    // then the active selection so it never vanishes from the dropdown
    for (const r of [...knownResolvers, ...settings.approvedResolvers, resolverFilter]) {
      const v = r.trim();
      if (!v || seen.has(v)) continue;
      seen.add(v);
      opts.push({ label: v, value: v });
    }
    return opts;
  }, [knownResolvers, settings.approvedResolvers, resolverFilter]);

  return (
    <SelectPillter
      label="Resolver"
      options={options}
      selectedValues={[resolverFilter]}
      onChange={(values: string[]) => setResolverFilter(values[0] ?? ALL_RESOLVERS)}
    />
  );
}
