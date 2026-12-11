import React, { useMemo, useState } from 'react';
import { Pencil, Plus, Search, Trash2 } from 'lucide-react';
import {
  ConfirmDialog,
  EmptyState,
  formatTimeAgo,
  ModalDialog,
  PageHeader,
  SeverityIndicator,
  StatusLabel,
} from '../components/SocPrimitives';
import { useAuth } from '../contexts/AuthContext';
import { useSocData } from '../contexts/SocDataContext';
import type { AssetItem, AssetType } from '../types/soc';
import { hasPermission, validateAssetInput } from '../utils/socLogic';

const ASSET_TYPE_LABELS: Record<AssetType, string> = {
  desktop: 'Desktop Computer',
  laptop: 'Laptop',
  windows_server: 'Windows Server',
  linux_server: 'Linux Server',
  network_device: 'Network Device',
  cloud_resource: 'Cloud Resource',
};

const EMPTY_FORM = {
  hostname: '',
  assetType: 'linux_server' as AssetType,
  ipAddress: '',
  macAddress: '',
  os: '',
  owner: '',
  department: '',
  location: '',
  criticality: 'high' as AssetItem['criticality'],
  monitoringStatus: 'active' as AssetItem['monitoringStatus'],
};

export const AssetsPage: React.FC = () => {
  const { user } = useAuth();
  const { assets, createAsset, updateAsset, deleteAsset } = useSocData();

  const canManage = user ? hasPermission(user.role, 'manage:assets') : false;
  const canDelete = user ? hasPermission(user.role, 'delete:assets') : false;

  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState<AssetType | 'all'>('all');
  const [modalOpen, setModalOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<AssetItem | null>(null);
  const [form, setForm] = useState(EMPTY_FORM);
  const [errors, setErrors] = useState<Record<string, string>>({});

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return assets.filter((a) => {
      if (typeFilter !== 'all' && a.assetType !== typeFilter) return false;
      if (
        q &&
        !`${a.assetCode} ${a.hostname} ${a.ipAddress} ${a.macAddress} ${a.os} ${a.owner} ${a.department} ${a.location}`
          .toLowerCase()
          .includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [assets, search, typeFilter]);

  const openCreate = () => {
    setEditingId(null);
    setForm(EMPTY_FORM);
    setErrors({});
    setModalOpen(true);
  };

  const openEdit = (asset: AssetItem) => {
    setEditingId(asset.id);
    setForm({
      hostname: asset.hostname,
      assetType: asset.assetType,
      ipAddress: asset.ipAddress,
      macAddress: asset.macAddress,
      os: asset.os,
      owner: asset.owner,
      department: asset.department,
      location: asset.location,
      criticality: asset.criticality,
      monitoringStatus: asset.monitoringStatus,
    });
    setErrors({});
    setModalOpen(true);
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const check = validateAssetInput(form);
    if (!check.valid) {
      setErrors(check.errors);
      return;
    }
    if (editingId) {
      updateAsset(editingId, form);
    } else {
      createAsset(form);
    }
    setModalOpen(false);
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="Asset Management"
        subtitle="Maintain authoritative inventory of desktops, laptops, servers, network appliances, and cloud workloads."
        actions={
          canManage && (
            <button
              type="button"
              onClick={openCreate}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-md bg-[#2589FF] hover:bg-[#1B76E3] text-[#F4F7FB]"
            >
              <Plus className="w-3.5 h-3.5" />
              Register Asset
            </button>
          )
        }
      />

      <div className="bg-[#101722] border border-[#202A38] rounded-lg p-3.5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-1 p-0.5 rounded bg-[#080C12] border border-[#202A38] flex-wrap">
          <button
            type="button"
            onClick={() => setTypeFilter('all')}
            className={`px-2.5 py-1 text-xs rounded ${
              typeFilter === 'all'
                ? 'bg-[#151D29] text-[#F4F7FB] border border-[#2589FF]/50'
                : 'text-[#8995A7] hover:text-[#F4F7FB] border border-transparent'
            }`}
          >
            All Types ({assets.length})
          </button>
          {(Object.keys(ASSET_TYPE_LABELS) as AssetType[]).map((t) => (
            <button
              key={t}
              type="button"
              onClick={() => setTypeFilter(t)}
              className={`px-2.5 py-1 text-xs rounded whitespace-nowrap ${
                typeFilter === t
                  ? 'bg-[#151D29] text-[#F4F7FB] border border-[#2589FF]/50'
                  : 'text-[#8995A7] hover:text-[#F4F7FB] border border-transparent'
              }`}
            >
              {ASSET_TYPE_LABELS[t]}
            </button>
          ))}
        </div>

        <div className="relative w-64">
          <label htmlFor="asset-search" className="sr-only">Search assets</label>
          <Search className="w-4 h-4 text-[#8995A7] absolute left-3 top-2.5" />
          <input
            id="asset-search"
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search hostname, IP, owner..."
            className="w-full pl-9 pr-3 py-1.5 text-xs rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
          />
        </div>
      </div>

      {filtered.length === 0 ? (
        <EmptyState
          title="No assets in inventory"
          description="Register enterprise servers, endpoints, or cloud resources to enable monitoring coverage."
          action={
            canManage && (
              <button
                type="button"
                onClick={openCreate}
                className="px-4 py-2 text-xs font-medium rounded bg-[#2589FF] text-[#F4F7FB]"
              >
                Register First Asset
              </button>
            )
          }
        />
      ) : (
        <div className="bg-[#101722] border border-[#202A38] rounded-lg overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#202A38] text-[11px] font-medium text-[#8995A7] bg-[#080C12]">
                  <th className="py-2.5 px-4">Asset ID</th>
                  <th className="py-2.5 px-4">Hostname & Type</th>
                  <th className="py-2.5 px-4">IP / MAC Address</th>
                  <th className="py-2.5 px-4">OS</th>
                  <th className="py-2.5 px-4">Owner & Location</th>
                  <th className="py-2.5 px-4">Criticality</th>
                  <th className="py-2.5 px-4">Monitoring</th>
                  <th className="py-2.5 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#202A38] text-xs">
                {filtered.map((a) => (
                  <tr key={a.id} className="hover:bg-[#151D29]">
                    <td className="py-3 px-4 font-mono text-[#2589FF] whitespace-nowrap">{a.assetCode}</td>
                    <td className="py-3 px-4">
                      <div className="font-mono text-[#F4F7FB]">{a.hostname}</div>
                      <div className="text-[11px] text-[#8995A7]">{ASSET_TYPE_LABELS[a.assetType]}</div>
                    </td>
                    <td className="py-3 px-4 font-mono whitespace-nowrap">
                      <div className="text-[#F4F7FB]">{a.ipAddress}</div>
                      <div className="text-[11px] text-[#8995A7]">{a.macAddress || '—'}</div>
                    </td>
                    <td className="py-3 px-4 text-[#F4F7FB]">{a.os}</td>
                    <td className="py-3 px-4">
                      <div className="text-[#F4F7FB]">{a.owner}</div>
                      <div className="text-[11px] text-[#8995A7]">
                        {a.department} · {a.location}
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      <SeverityIndicator severity={a.criticality} />
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <StatusLabel status={a.monitoringStatus} />
                      <div className="text-[11px] font-mono text-[#8995A7]">{formatTimeAgo(a.lastSeen)}</div>
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        {canManage && (
                          <button
                            type="button"
                            aria-label={`Edit ${a.hostname}`}
                            onClick={() => openEdit(a)}
                            className="p-1.5 rounded bg-[#151D29] text-[#8995A7] hover:text-[#F4F7FB] border border-[#202A38]"
                          >
                            <Pencil className="w-3.5 h-3.5" />
                          </button>
                        )}
                        {canDelete && (
                          <button
                            type="button"
                            aria-label={`Delete ${a.hostname}`}
                            onClick={() => setDeleteTarget(a)}
                            className="p-1.5 rounded bg-[#151D29] text-[#8995A7] hover:text-[#FF405A] border border-[#202A38]"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Register / Edit Asset Modal */}
      <ModalDialog
        open={modalOpen}
        title={editingId ? 'Update Asset Record' : 'Register IT Asset'}
        onClose={() => setModalOpen(false)}
      >
        <form onSubmit={handleSubmit} noValidate className="space-y-3 text-xs">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="space-y-1">
              <label htmlFor="ast-host" className="text-[#8995A7] block">Hostname</label>
              <input
                id="ast-host"
                type="text"
                value={form.hostname}
                onChange={(e) => setForm({ ...form, hostname: e.target.value })}
                placeholder="api-prod-04.aegis.corp"
                className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB] font-mono"
              />
              {errors.hostname && <p className="text-[#FF405A]">{errors.hostname}</p>}
            </div>

            <div className="space-y-1">
              <label htmlFor="ast-type" className="text-[#8995A7] block">Asset Type</label>
              <select
                id="ast-type"
                value={form.assetType}
                onChange={(e) => setForm({ ...form, assetType: e.target.value as AssetType })}
                className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
              >
                {(Object.keys(ASSET_TYPE_LABELS) as AssetType[]).map((t) => (
                  <option key={t} value={t}>{ASSET_TYPE_LABELS[t]}</option>
                ))}
              </select>
            </div>

            <div className="space-y-1">
              <label htmlFor="ast-ip" className="text-[#8995A7] block">IP Address</label>
              <input
                id="ast-ip"
                type="text"
                value={form.ipAddress}
                onChange={(e) => setForm({ ...form, ipAddress: e.target.value })}
                placeholder="10.24.8.40"
                className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB] font-mono"
              />
              {errors.ipAddress && <p className="text-[#FF405A]">{errors.ipAddress}</p>}
            </div>

            <div className="space-y-1">
              <label htmlFor="ast-mac" className="text-[#8995A7] block">MAC Address</label>
              <input
                id="ast-mac"
                type="text"
                value={form.macAddress}
                onChange={(e) => setForm({ ...form, macAddress: e.target.value })}
                placeholder="00:50:56:9A:00:11"
                className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB] font-mono"
              />
            </div>

            <div className="space-y-1">
              <label htmlFor="ast-os" className="text-[#8995A7] block">Operating System</label>
              <input
                id="ast-os"
                type="text"
                value={form.os}
                onChange={(e) => setForm({ ...form, os: e.target.value })}
                placeholder="Ubuntu 24.04 LTS"
                className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
              />
              {errors.os && <p className="text-[#FF405A]">{errors.os}</p>}
            </div>

            <div className="space-y-1">
              <label htmlFor="ast-owner" className="text-[#8995A7] block">Owner</label>
              <input
                id="ast-owner"
                type="text"
                value={form.owner}
                onChange={(e) => setForm({ ...form, owner: e.target.value })}
                placeholder="Platform SRE"
                className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
              />
              {errors.owner && <p className="text-[#FF405A]">{errors.owner}</p>}
            </div>

            <div className="space-y-1">
              <label htmlFor="ast-dept" className="text-[#8995A7] block">Department</label>
              <input
                id="ast-dept"
                type="text"
                value={form.department}
                onChange={(e) => setForm({ ...form, department: e.target.value })}
                placeholder="Core Engineering"
                className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
              />
              {errors.department && <p className="text-[#FF405A]">{errors.department}</p>}
            </div>

            <div className="space-y-1">
              <label htmlFor="ast-loc" className="text-[#8995A7] block">Location</label>
              <input
                id="ast-loc"
                type="text"
                value={form.location}
                onChange={(e) => setForm({ ...form, location: e.target.value })}
                placeholder="us-east1 / Frankfurt DC"
                className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
              />
              {errors.location && <p className="text-[#FF405A]">{errors.location}</p>}
            </div>

            <div className="space-y-1">
              <label htmlFor="ast-crit" className="text-[#8995A7] block">Criticality</label>
              <select
                id="ast-crit"
                value={form.criticality}
                onChange={(e) => setForm({ ...form, criticality: e.target.value as AssetItem['criticality'] })}
                className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </div>

            <div className="space-y-1">
              <label htmlFor="ast-status" className="text-[#8995A7] block">Monitoring Status</label>
              <select
                id="ast-status"
                value={form.monitoringStatus}
                onChange={(e) => setForm({ ...form, monitoringStatus: e.target.value as AssetItem['monitoringStatus'] })}
                className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
              >
                <option value="active">Active</option>
                <option value="degraded">Degraded</option>
                <option value="offline">Offline</option>
                <option value="unmonitored">Unmonitored</option>
              </select>
            </div>
          </div>

          <div className="flex justify-end gap-2 pt-3 border-t border-[#202A38]">
            <button
              type="button"
              onClick={() => setModalOpen(false)}
              className="px-3.5 py-2 rounded bg-[#151D29] text-[#F4F7FB] border border-[#202A38]"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="px-4 py-2 rounded bg-[#2589FF] hover:bg-[#1B76E3] text-[#F4F7FB] font-medium"
            >
              {editingId ? 'Save Changes' : 'Register Asset'}
            </button>
          </div>
        </form>
      </ModalDialog>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="Delete Asset from Inventory"
        description={
          deleteTarget
            ? `Are you sure you want to remove ${deleteTarget.hostname} (${deleteTarget.ipAddress}) from SOC Sentinel inventory? This action is recorded in Audit Logs.`
            : ''
        }
        confirmLabel="Remove Asset"
        danger
        onCancel={() => setDeleteTarget(null)}
        onConfirm={() => {
          if (deleteTarget) deleteAsset(deleteTarget.id);
          setDeleteTarget(null);
        }}
      />
    </div>
  );
};
