import {
	buildBackendHeaders,
	clearAuthCookies,
	getApiUrl,
	parseApiError
} from '#lib/server/api.ts';
import { error, fail, isHttpError, isRedirect, redirect, type Actions } from '@sveltejs/kit';
import type { PageServerLoad } from './$types';

export interface AdminUserItem {
	id: string;
	full_name: string;
	email: string;
	role: string;
	status: string;
	token_version: number;
	mfa_enabled: boolean;
	created_at: string;
	updated_at: string;
}

export interface AuditLogItem {
	id: string;
	actor_id?: string;
	actor_email?: string;
	actor_role?: string;
	action: string;
	resource_type: string;
	resource_id?: string;
	status: string;
	ip_address: string;
	user_agent: string;
	created_at: string;
}

function parsePositiveInt(raw: string | null, fallback: number): number {
	if (!raw) return fallback;
	const parsed = Number.parseInt(raw, 10);
	return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

export const load = (async (event) => {
	const { locals, fetch, cookies, url } = event;

	if (!locals.user) {
		redirect(303, '/login');
	}

	if (locals.user.role !== 'admin') {
		error(403, 'Akses Ditolak: Halaman ini hanya dapat diakses oleh Administrator.');
	}

	const accessToken = cookies.get('access_token');
	if (!accessToken) {
		redirect(303, '/login');
	}

	const usersPage = parsePositiveInt(url.searchParams.get('usersPage'), 1);
	const logsPage = parsePositiveInt(url.searchParams.get('logsPage'), 1);
	const activeTab = url.searchParams.get('tab') === 'audit' ? 'audit' : 'users';
	const usersLimit = 20;
	const logsLimit = 20;

	let users: AdminUserItem[] = [];
	let totalUsers = 0;
	let auditLogs: AuditLogItem[] = [];
	let totalAuditLogs = 0;

	try {
		const authHeaders = buildBackendHeaders(event, { Authorization: `Bearer ${accessToken}` });

		// 1. Paginated users list
		const usersRes = await fetch(
			`${getApiUrl()}/admin/users?page=${usersPage}&limit=${usersLimit}`,
			{ method: 'GET', headers: authHeaders }
		);

		if (usersRes.status === 401) {
			clearAuthCookies(cookies);
			redirect(303, '/login');
		}

		if (usersRes.status === 403) {
			error(403, 'Akses Ditolak: Izin tidak mencukupi untuk mengakses data ini.');
		}

		if (usersRes.ok) {
			const usersData = await usersRes.json();
			users = usersData.data || [];
			totalUsers = usersData.total_count ?? users.length;
		}

		// 2. Paginated SOC 2 audit logs
		const logsRes = await fetch(
			`${getApiUrl()}/admin/audit-logs?page=${logsPage}&limit=${logsLimit}`,
			{ method: 'GET', headers: authHeaders }
		);

		if (logsRes.ok) {
			const logsData = await logsRes.json();
			auditLogs = logsData.data || [];
			totalAuditLogs = logsData.total_count || 0;
		}

		return {
			user: locals.user,
			activeTab,
			users,
			totalUsers,
			usersPage,
			usersLimit,
			auditLogs,
			totalAuditLogs,
			logsPage,
			logsLimit
		};
	} catch (err) {
		if (isHttpError(err) || isRedirect(err)) {
			throw err;
		}

		error(500, 'Gagal terhubung dengan server backend');
	}
}) satisfies PageServerLoad;

export const actions: Actions = {
	updateStatus: async (event) => {
		const { request, fetch, cookies, locals } = event;
		if (!locals.user || locals.user.role !== 'admin') {
			return fail(403, { adminError: 'Akses ditolak' });
		}

		const accessToken = cookies.get('access_token');
		if (!accessToken) {
			redirect(303, '/login');
		}

		const formData = await request.formData();
		const userId = (formData.get('user_id') as string)?.trim();
		const status = (formData.get('status') as string)?.trim();

		if (!userId || (status !== 'active' && status !== 'suspended')) {
			return fail(400, { adminError: 'Parameter pengguna atau status tidak valid' });
		}

		try {
			const res = await fetch(`${getApiUrl()}/admin/users/${encodeURIComponent(userId)}/status`, {
				method: 'PATCH',
				headers: buildBackendHeaders(event, {
					Authorization: `Bearer ${accessToken}`,
					'Content-Type': 'application/json'
				}),
				body: JSON.stringify({ status })
			});

			if (!res.ok) {
				const message = await parseApiError(res, 'Gagal memperbarui status pengguna');
				return fail(res.status, { adminError: message });
			}

			return {
				adminSuccess:
					status === 'suspended'
						? 'Pengguna berhasil dinonaktifkan dan seluruh sesinya telah dicabut seketika.'
						: 'Pengguna berhasil diaktifkan kembali.'
			};
		} catch {
			return fail(500, { adminError: 'Gagal terhubung dengan server backend' });
		}
	}
};
