<script lang="ts">
	import * as Card from '#lib/components/ui/card/index.js';
	import { Button } from '#lib/components/ui/button/index.js';
	import ShieldCheck from '@lucide/svelte/icons/shield-check';
	import KeyRound from '@lucide/svelte/icons/key-round';
	import Lock from '@lucide/svelte/icons/lock';
	import type { PageData } from './$types';

	let { data }: { data: PageData } = $props();
</script>

<svelte:head>
	<title>Identity &amp; Access Platform</title>
	<meta
		name="description"
		content="Enterprise Authentication & Authorization platform with Argon2id, RFC 6238 TOTP MFA, PBAC, and immediate session revocation."
	/>
</svelte:head>

<main class="flex min-h-screen items-center justify-center bg-background p-4 sm:p-6">
	<Card.Root class="w-full max-w-xl shadow-lg">
		<Card.Header class="space-y-3 text-center">
			<div class="mx-auto flex size-12 items-center justify-center rounded-full bg-primary/10 text-primary">
				<ShieldCheck class="size-6" />
			</div>
			<h1 class="text-2xl font-bold tracking-tight sm:text-3xl">
				Identity &amp; Access Management
			</h1>
			<Card.Description>
				Platform autentikasi dan otorisasi dengan Argon2id, TOTP 2FA terenkripsi, Refresh Token Rotation, PBAC granular, dan audit trail permanen.
			</Card.Description>
		</Card.Header>

		<Card.Content class="space-y-6">
			<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
				<div class="rounded-lg border bg-muted/30 p-3.5 text-sm">
					<div class="mb-1 flex items-center gap-2 font-semibold">
						<KeyRound class="size-4 text-primary" />
						<span>Zero-Delay Revocation</span>
					</div>
					<p class="text-xs text-muted-foreground">
						Blacklist JTI saat logout, deteksi reuse refresh token, dan sinkronisasi <code>token_version</code>.
					</p>
				</div>
				<div class="rounded-lg border bg-muted/30 p-3.5 text-sm">
					<div class="mb-1 flex items-center gap-2 font-semibold">
						<Lock class="size-4 text-primary" />
						<span>RFC 6238 TOTP MFA</span>
					</div>
					<p class="text-xs text-muted-foreground">
						Secret 2FA terenkripsi AES-256-GCM, proteksi replay, dan 8 kode pemulihan sekali pakai.
					</p>
				</div>
			</div>

			<div class="flex flex-col gap-3 sm:flex-row">
				{#if data.user}
					<Button href="/dashboard" class="w-full">Buka Dashboard</Button>
					{#if data.user.role === 'admin'}
						<Button href="/admin" variant="outline" class="w-full">Panel Admin</Button>
					{/if}
				{:else}
					<Button href="/login" class="w-full">Masuk ke Akun</Button>
					<Button href="/register" variant="outline" class="w-full">Daftar Akun Baru</Button>
				{/if}
			</div>
		</Card.Content>
	</Card.Root>
</main>
