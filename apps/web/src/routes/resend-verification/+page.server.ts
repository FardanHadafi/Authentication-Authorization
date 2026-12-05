import { ResendVerificationSchema } from '#lib/schemas/auth.ts';
import { buildBackendHeaders, getApiUrl, parseApiError } from '#lib/server/api.ts';
import { fail, redirect, type Actions } from '@sveltejs/kit';
import type { PageServerLoad } from './$types';
import * as v from 'valibot';

export const load = (async ({ locals, url }) => {
	if (locals.user) {
		redirect(303, '/dashboard');
	}

	return {
		email: url.searchParams.get('email') || ''
	};
}) satisfies PageServerLoad;

export const actions: Actions = {
	default: async (event) => {
		const { request, fetch } = event;
		const formData = await request.formData();
		const emailRaw = formData.get('email')?.toString() || '';

		const result = v.safeParse(ResendVerificationSchema, Object.fromEntries(formData));
		if (!result.success) {
			return fail(400, {
				errors: v.flatten<typeof ResendVerificationSchema>(result.issues).nested,
				email: emailRaw
			});
		}

		try {
			const response = await fetch(`${getApiUrl()}/auth/resend-verification`, {
				method: 'POST',
				headers: buildBackendHeaders(event, { 'Content-Type': 'application/json' }),
				body: JSON.stringify({
					email: result.output.email
				})
			});

			if (!response.ok) {
				const message = await parseApiError(response, 'Gagal mengirim ulang email verifikasi');
				return fail(response.status, {
					message,
					email: emailRaw
				});
			}

			const data = await response.json();

			return {
				success: true,
				message:
					data.message ||
					'Jika email terdaftar dan belum diverifikasi, tautan verifikasi baru telah dikirimkan ke kotak masuk Anda.'
			};
		} catch {
			return fail(500, {
				message: 'Gagal terhubung dengan server backend',
				email: emailRaw
			});
		}
	}
};
