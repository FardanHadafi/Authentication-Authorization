import { LoginSchema } from '#lib/schemas/auth.ts';
import {
	buildBackendHeaders,
	getApiUrl,
	parseApiError,
	setAuthCookies
} from '#lib/server/api.ts';
import { fail, redirect, type Actions } from '@sveltejs/kit';
import type { PageServerLoad } from './$types';
import * as v from 'valibot';

export const load: PageServerLoad = async ({ locals, url }) => {
	if (locals.user) {
		redirect(303, '/dashboard');
	}

	return {
		resetSuccess: url.searchParams.get('reset') === 'true'
	};
};

export const actions: Actions = {
	login: async (event) => {
		const { request, fetch, cookies } = event;
		const formData = await request.formData();
		const result = v.safeParse(LoginSchema, Object.fromEntries(formData));
		if (!result.success) {
			return fail(400, {
				errors: v.flatten<typeof LoginSchema>(result.issues).nested
			});
		}

		try {
			const response = await fetch(`${getApiUrl()}/auth/login`, {
				method: 'POST',
				headers: buildBackendHeaders(event, { 'Content-Type': 'application/json' }),
				body: JSON.stringify({
					email: result.output.email,
					password: result.output.password
				})
			});

			if (!response.ok) {
				const message = await parseApiError(response, 'Login gagal');
				return fail(response.status, { message });
			}

			const data = await response.json();

			if (data.mfa_required) {
				return {
					mfaRequired: true as const,
					mfaToken: String(data.mfa_token || ''),
					email: result.output.email,
					message: undefined as string | undefined
				};
			}

			setAuthCookies(cookies, data.access_token, data.refresh_token);
		} catch {
			return fail(500, { message: 'Gagal terhubung dengan server backend' });
		}

		redirect(303, '/dashboard');
	},

	verifyMfa: async (event) => {
		const { request, fetch, cookies } = event;
		const formData = await request.formData();
		const mfaToken = (formData.get('mfa_token') as string)?.trim();
		const code = (formData.get('code') as string)?.trim();
		const recoveryCode = (formData.get('recovery_code') as string)?.trim();

		if (!mfaToken) {
			return fail(400, {
				message: 'Sesi verifikasi 2FA tidak valid atau sudah kedaluwarsa'
			});
		}

		if (!code && !recoveryCode) {
			return fail(400, {
				mfaRequired: true,
				mfaToken,
				message: 'Masukkan 6-digit kode verifikasi atau kode pemulihan'
			});
		}

		try {
			const response = await fetch(`${getApiUrl()}/auth/mfa/verify`, {
				method: 'POST',
				headers: buildBackendHeaders(event, { 'Content-Type': 'application/json' }),
				body: JSON.stringify({
					mfa_token: mfaToken,
					code: code || undefined,
					recovery_code: recoveryCode || undefined
				})
			});

			if (!response.ok) {
				const message = await parseApiError(response, 'Kode verifikasi 2FA tidak valid');
				return fail(response.status, {
					mfaRequired: true,
					mfaToken,
					message
				});
			}

			const data = await response.json();
			setAuthCookies(cookies, data.access_token, data.refresh_token);
		} catch {
			return fail(500, {
				mfaRequired: true,
				mfaToken,
				message: 'Gagal terhubung dengan server backend'
			});
		}

		redirect(303, '/dashboard');
	}
};
