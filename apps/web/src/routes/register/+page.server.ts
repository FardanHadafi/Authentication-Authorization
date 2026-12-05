import { RegisterSchema } from '#lib/schemas/auth.ts';
import { buildBackendHeaders, getApiUrl, parseApiError } from '#lib/server/api.ts';
import { fail, redirect, type Actions } from '@sveltejs/kit';
import type { PageServerLoad } from './$types';
import * as v from 'valibot';

export const load: PageServerLoad = async ({ locals }) => {
	if (locals.user) {
		redirect(303, '/dashboard');
	}
};

export const actions: Actions = {
	default: async (event) => {
		const { request, fetch } = event;
		const formData = await request.formData();
		const result = v.safeParse(RegisterSchema, Object.fromEntries(formData));
		if (!result.success) {
			return fail(400, {
				errors: v.flatten<typeof RegisterSchema>(result.issues).nested
			});
		}

		try {
			const response = await fetch(`${getApiUrl()}/auth/register`, {
				method: 'POST',
				headers: buildBackendHeaders(event, { 'Content-Type': 'application/json' }),
				body: JSON.stringify({
					full_name: result.output.full_name,
					email: result.output.email,
					password: result.output.password
				})
			});

			if (!response.ok) {
				const message = await parseApiError(response, 'Pendaftaran gagal');
				return fail(response.status, { message });
			}

			return { success: true };
		} catch {
			return fail(500, { message: 'Gagal terhubung dengan server backend' });
		}
	}
};
