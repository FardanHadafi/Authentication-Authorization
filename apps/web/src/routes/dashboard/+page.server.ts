import { ChangePasswordSchema } from '#lib/schemas/auth.ts';
import {
	buildBackendHeaders,
	clearAuthCookies,
	getApiUrl,
	parseApiError
} from '#lib/server/api.ts';
import { fail, redirect, type Actions } from '@sveltejs/kit';
import type { PageServerLoad } from './$types';
import QRCode from 'qrcode';
import * as v from 'valibot';

export interface UserProfile {
	id: string;
	email: string;
	role: string;
	full_name?: string;
	status?: string;
	token_version?: number;
	mfa_enabled?: boolean;
	created_at?: string;
	updated_at?: string;
}

export const load = (async (event) => {
	const { locals, fetch, cookies } = event;
	if (!locals.user) {
		redirect(303, '/login');
	}

	const accessToken = cookies.get('access_token');
	if (!accessToken) {
		redirect(303, '/login');
	}

	// locals.user is already verified against backend /api/auth/me inside hooks.server.ts
	const profile: UserProfile = locals.user;
	let permissions: string[] = [];

	try {
		const permsRes = await fetch(`${getApiUrl()}/auth/me/permissions`, {
			method: 'GET',
			headers: buildBackendHeaders(event, { Authorization: `Bearer ${accessToken}` })
		});

		if (permsRes.status === 401) {
			clearAuthCookies(cookies);
			redirect(303, '/login');
		}

		if (permsRes.ok) {
			const permsData = await permsRes.json();
			permissions = permsData.permissions || [];
		}
	} catch {
		permissions = [];
	}

	return {
		user: profile,
		permissions
	};
}) satisfies PageServerLoad;

export const actions: Actions = {
	logout: async (event) => {
		const { fetch, cookies } = event;
		const accessToken = cookies.get('access_token');
		const refreshToken = cookies.get('refresh_token');

		try {
			if (accessToken) {
				await fetch(`${getApiUrl()}/auth/logout`, {
					method: 'POST',
					headers: buildBackendHeaders(event, {
						Authorization: `Bearer ${accessToken}`,
						'Content-Type': 'application/json'
					}),
					body: JSON.stringify({ refresh_token: refreshToken || '' })
				});
			}
		} catch {
			// Best-effort revocation; always clear browser cookies
		}

		clearAuthCookies(cookies);
		redirect(303, '/login');
	},

	changePassword: async (event) => {
		const { request, fetch, cookies } = event;
		const accessToken = cookies.get('access_token');
		if (!accessToken) {
			redirect(303, '/login');
		}

		const formData = await request.formData();
		const result = v.safeParse(ChangePasswordSchema, Object.fromEntries(formData));
		if (!result.success) {
			return fail(400, {
				passwordErrors: v.flatten<typeof ChangePasswordSchema>(result.issues).nested
			});
		}

		try {
			const res = await fetch(`${getApiUrl()}/auth/change-password`, {
				method: 'POST',
				headers: buildBackendHeaders(event, {
					Authorization: `Bearer ${accessToken}`,
					'Content-Type': 'application/json'
				}),
				body: JSON.stringify(result.output)
			});

			if (!res.ok) {
				const message = await parseApiError(res, 'Gagal mengubah kata sandi');
				return fail(res.status, { passwordActionError: message });
			}
		} catch {
			return fail(500, { passwordActionError: 'Gagal terhubung dengan server backend' });
		}

		clearAuthCookies(cookies);
		redirect(303, '/login?reset=true');
	},

	setupMfa: async (event) => {
		const { fetch, cookies } = event;
		const accessToken = cookies.get('access_token');
		if (!accessToken) {
			redirect(303, '/login');
		}

		try {
			const res = await fetch(`${getApiUrl()}/auth/mfa/setup`, {
				method: 'POST',
				headers: buildBackendHeaders(event, {
					Authorization: `Bearer ${accessToken}`,
					'Content-Type': 'application/json'
				})
			});

			if (!res.ok) {
				const message = await parseApiError(res, 'Gagal memulai setup MFA');
				return fail(res.status, { mfaActionError: message });
			}

			const setupData = await res.json();
			let qrCodeDataUrl = setupData.qr_code_data_url;
			if (!qrCodeDataUrl && setupData.qr_code_url) {
				try {
					qrCodeDataUrl = await QRCode.toDataURL(setupData.qr_code_url, {
						width: 250,
						margin: 2
					});
				} catch {
					// ignore fallback QR error
				}
			}

			return {
				setupData: {
					secret: setupData.secret,
					qrCodeUrl: setupData.qr_code_url,
					qrCodeDataUrl: qrCodeDataUrl || '',
					recoveryCodes: setupData.recovery_codes || []
				}
			};
		} catch {
			return fail(500, { mfaActionError: 'Gagal terhubung dengan server backend' });
		}
	},

	enableMfa: async (event) => {
		const { request, fetch, cookies } = event;
		const accessToken = cookies.get('access_token');
		if (!accessToken) {
			redirect(303, '/login');
		}

		const formData = await request.formData();
		const code = (formData.get('code') as string)?.trim();

		if (!code) {
			return fail(400, { mfaActionError: 'Kode verifikasi 6-digit wajib diisi' });
		}

		try {
			const res = await fetch(`${getApiUrl()}/auth/mfa/enable`, {
				method: 'POST',
				headers: buildBackendHeaders(event, {
					Authorization: `Bearer ${accessToken}`,
					'Content-Type': 'application/json'
				}),
				body: JSON.stringify({ code })
			});

			if (!res.ok) {
				const message = await parseApiError(res, 'Kode verifikasi salah atau kedaluwarsa');
				return fail(res.status, { mfaActionError: message });
			}

			return {
				mfaSuccessMessage: 'Multi-Factor Authentication (2FA) berhasil diaktifkan!'
			};
		} catch {
			return fail(500, { mfaActionError: 'Gagal terhubung dengan server backend' });
		}
	},

	disableMfa: async (event) => {
		const { request, fetch, cookies } = event;
		const accessToken = cookies.get('access_token');
		if (!accessToken) {
			redirect(303, '/login');
		}

		const formData = await request.formData();
		const code = (formData.get('code') as string)?.trim();
		const password = (formData.get('password') as string)?.trim();

		if (!code || !password) {
			return fail(400, { mfaActionError: 'Password dan kode 6-digit TOTP wajib diisi' });
		}

		try {
			const res = await fetch(`${getApiUrl()}/auth/mfa/disable`, {
				method: 'POST',
				headers: buildBackendHeaders(event, {
					Authorization: `Bearer ${accessToken}`,
					'Content-Type': 'application/json'
				}),
				body: JSON.stringify({ code, password })
			});

			if (!res.ok) {
				const message = await parseApiError(
					res,
					'Gagal menonaktifkan 2FA. Periksa password dan kode Anda.'
				);
				return fail(res.status, { mfaActionError: message });
			}

			return {
				mfaSuccessMessage: '2FA berhasil dinonaktifkan.'
			};
		} catch {
			return fail(500, { mfaActionError: 'Gagal terhubung dengan server backend' });
		}
	}
};
