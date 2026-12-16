<script lang="ts">
  import '../app.css';
  import { onMount } from 'svelte';
  import type { LayoutProps } from './$types';

  let { children }: LayoutProps = $props();

  // Theme management
  let theme = $state<'light' | 'dark'>('dark');
  
  onMount(() => {
    const saved = localStorage.getItem('theme') as 'light' | 'dark' | null;
    const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
    theme = saved || (prefersDark ? 'dark' : 'light');
    document.documentElement.dataset.theme = theme;
  });

  function toggleTheme() {
    theme = theme === 'dark' ? 'light' : 'dark';
    localStorage.setItem('theme', theme);
    document.documentElement.dataset.theme = theme;
  }
</script>

{@render children()}

<button
  class="theme-toggle btn-secondary"
  onclick={toggleTheme}
  aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
  title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
>
  {theme === 'dark' ? 'Light theme' : 'Dark theme'}
</button>
