import { dev } from '$app/env';
import type { Handle } from '@sveltejs/kit/hooks';
import {
	buildBackendHeaders,
	clearAuthCookies,
	getApiUrl,
	setAuthCookies
} from '#lib/server/api.ts';

function applySecurityHeaders(response: Response): Response {
	const headers = new Headers(response.headers);
	headers.set('X-Content-Type-Options', 'nosniff');
	headers.set('X-Frame-Options', 'DENY');
	headers.set('Referrer-Policy', 'strict-origin-when-cross-origin');
	headers.set('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
	if (!dev) {
		headers.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
	}
	return new Response(response.body, {
		status: response.status,
		statusText: response.statusText,
		headers
	});
}

export const handle: Handle = async ({ event, resolve }) => {
	const apiUrl = getApiUrl();
	let accessToken = event.cookies.get('access_token');
	const refreshToken = event.cookies.get('refresh_token');

	let user: App.Locals['user'] = null;

	// 1. Always verify access token with backend Go API (validates signature, expiry, revocation, and account status)
	if (accessToken) {
		try {
			const profileRes = await event.fetch(`${apiUrl}/auth/me`, {
				method: 'GET',
				headers: buildBackendHeaders(event, {
					Authorization: `Bearer ${accessToken}`
				})
			});

			if (profileRes.ok) {
				user = await profileRes.json();
			} else if (profileRes.status === 401 || profileRes.status === 403) {
				accessToken = undefined;
			}
		} catch {
			// Backend temporarily unreachable: keep user null (fail-closed, never trust unverified cookies)
			user = null;
		}
	}

	// 2. Silent Refresh: if access token is missing/expired/revoked and a refresh token exists, rotate tokens
	if (!user && refreshToken) {
		try {
			const res = await event.fetch(`${apiUrl}/auth/refresh`, {
				method: 'POST',
				headers: buildBackendHeaders(event, {
					'Content-Type': 'application/json'
				}),
				body: JSON.stringify({ refresh_token: refreshToken })
			});

			if (res.ok) {
				const data = await res.json();
				setAuthCookies(event.cookies, data.access_token, data.refresh_token);
				if (data.user) {
					user = data.user;
				}
			} else {
				clearAuthCookies(event.cookies);
			}
		} catch {
			user = null;
		}
	} else if (!user && event.cookies.get('access_token') && !refreshToken) {
		clearAuthCookies(event.cookies);
	}

	event.locals.user = user;

	const response = await resolve(event);
	return applySecurityHeaders(response);
};
