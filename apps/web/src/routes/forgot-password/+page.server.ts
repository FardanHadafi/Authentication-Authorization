import * as v from 'valibot';
import type { PageServerLoad } from './$types';
import { fail, redirect, type Actions } from '@sveltejs/kit';
import { ForgotPasswordSchema } from '#lib/schemas/auth.ts';
import { buildBackendHeaders, getApiUrl, parseApiError } from '#lib/server/api.ts';

export const load = (async ({ locals }) => {
	if (locals.user) {
		redirect(303, '/dashboard');
	}
}) satisfies PageServerLoad;

export const actions = {
	default: async (event) => {
		const { request, fetch } = event;
		const formData = await request.formData();
		const emailRaw = formData.get('email')?.toString() || '';

		const result = v.safeParse(ForgotPasswordSchema, Object.fromEntries(formData));
		if (!result.success) {
			return fail(400, {
				errors: v.flatten<typeof ForgotPasswordSchema>(result.issues).nested,
				email: emailRaw
			});
		}

		try {
			const response = await fetch(`${getApiUrl()}/auth/forgot-password`, {
				method: 'POST',
				headers: buildBackendHeaders(event, { 'Content-Type': 'application/json' }),
				body: JSON.stringify({
					email: result.output.email
				})
			});

			if (!response.ok) {
				const message = await parseApiError(response, 'Gagal memproses permintaan reset password');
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
					'Jika email terdaftar di sistem kami, instruksi reset kata sandi telah dikirimkan ke kotak masuk Anda.'
			};
		} catch {
			return fail(500, {
				message: 'Gagal terhubung dengan server',
				email: emailRaw
			});
		}
	}
} satisfies Actions;
