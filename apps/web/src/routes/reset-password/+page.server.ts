import { fail, redirect, type Actions } from '@sveltejs/kit';
import type { PageServerLoad } from './$types';
import * as v from 'valibot';
import { ResetPasswordSchema } from '#lib/schemas/auth.ts';
import { buildBackendHeaders, getApiUrl, parseApiError } from '#lib/server/api.ts';

export const load = (async ({ locals, url }) => {
	if (locals.user) {
		redirect(303, '/dashboard');
	}

	const token = url.searchParams.get('token');
	if (!token) {
		redirect(303, '/login');
	}

	return { token };
}) satisfies PageServerLoad;

export const actions = {
	default: async (event) => {
		const { request, fetch } = event;
		const formData = await request.formData();
		const tokenRaw = formData.get('token')?.toString() || '';

		const result = v.safeParse(ResetPasswordSchema, Object.fromEntries(formData));
		if (!result.success) {
			return fail(400, {
				errors: v.flatten<typeof ResetPasswordSchema>(result.issues).nested,
				token: tokenRaw
			});
		}

		try {
			const response = await fetch(`${getApiUrl()}/auth/reset-password`, {
				method: 'POST',
				headers: buildBackendHeaders(event, { 'Content-Type': 'application/json' }),
				body: JSON.stringify({
					token: result.output.token,
					new_password: result.output.new_password,
					confirm_new_password: result.output.confirm_new_password
				})
			});

			if (!response.ok) {
				const message = await parseApiError(response, 'Gagal reset password');
				return fail(response.status, {
					message,
					token: tokenRaw
				});
			}
		} catch {
			return fail(500, {
				message: 'Gagal terhubung dengan server',
				token: tokenRaw
			});
		}

		redirect(303, '/login?reset=true');
	}
} satisfies Actions;
