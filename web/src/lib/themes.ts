// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import type { Schemas } from './http';

export type UITheme = Schemas['UITheme'];
export type TerminalTheme = Schemas['TerminalTheme'];

/** Swatch colours of an interface theme, for the picker preview only. */
export interface UIThemeInfo {
  id: UITheme;
  bg: string;
  fg: string;
  dim: string;
  hi: string;
  bad: string;
}

// The colours themselves live in theme.css; these copies only draw the
// previews of the picker.
export const UI_THEMES: readonly UIThemeInfo[] = [
  { id: 'amber', bg: '#0c0c0b', fg: '#dcd8cc', dim: '#8f8a7d', hi: '#e8a53a', bad: '#ec5a45' },
  { id: 'slate', bg: '#0f1216', fg: '#d5dbe3', dim: '#8a95a4', hi: '#7fb2ff', bad: '#f06a5a' },
  { id: 'phosphor', bg: '#070b08', fg: '#bfe9c7', dim: '#73a07d', hi: '#5fe08a', bad: '#ff7a5c' },
  { id: 'paper', bg: '#f4f1e8', fg: '#1d1c18', dim: '#5c574b', hi: '#1d1c18', bad: '#b3301c' },
  { id: 'high-contrast', bg: '#000000', fg: '#ffffff', dim: '#cfcfcf', hi: '#38e1ff', bad: '#ff6b57' },
  { id: 'classic', bg: '#f1eee6', fg: '#1d1c18', dim: '#57524a', hi: '#e8a53a', bad: '#b3301c' },
  { id: 'classic-dark', bg: '#0c0c0b', fg: '#dcd8cc', dim: '#a29d90', hi: '#e8a53a', bad: '#ec5a45' },
];

/**
 * The layout a theme goes with: the console's own ("Mix 1": status bar,
 * rail, monospace) or the classic one (top bar, side menu, proportional
 * type). One application, two layouts (ADR-0015).
 */
export type Skin = 'console' | 'classic';

export function skinOf(theme: UITheme): Skin {
  return theme === 'classic' || theme === 'classic-dark' ? 'classic' : 'console';
}

/**
 * A web terminal colour scheme: background, text, the colours of the
 * settings preview, and the 16 ANSI colours (black, red, green, yellow,
 * blue, magenta, cyan, white, then their bright variants) that programs
 * such as ls and the shell prompt use.
 */
export interface TerminalThemeInfo {
  id: TerminalTheme;
  bg: string;
  fg: string;
  green: string;
  blue: string;
  yellow: string;
  red: string;
  dim: string;
  cyan: string;
  ansi: readonly string[];
}

export const TERMINAL_THEMES: readonly TerminalThemeInfo[] = [
  { id: 'bastion', bg: '#070706', fg: '#d6d2c4', green: '#9cc77e', blue: '#8fb0d8', yellow: '#e8c46a', red: '#ff7b66', dim: '#7d786c', cyan: '#7fc4d4',
    ansi: ['#2a2925', '#ff7b66', '#9cc77e', '#e8c46a', '#8fb0d8', '#d79bd0', '#7fc4d4', '#d6d2c4', '#7d786c', '#ff9e8c', '#b6e09a', '#f5d98e', '#aecbf0', '#ebb6e5', '#a3dde9', '#f4f1e8'] },
  { id: 'amber-phosphor', bg: '#0d0800', fg: '#ffb43a', green: '#ffcf70', blue: '#ffd98f', yellow: '#ffe2a6', red: '#ff7a3a', dim: '#9a6a1e', cyan: '#ffc65a',
    ansi: ['#3a2600', '#ff7a3a', '#ffcf70', '#ffe2a6', '#ffd98f', '#ff9f5a', '#ffc65a', '#ffb43a', '#9a6a1e', '#ff9a62', '#ffdd94', '#fff0cc', '#ffe6b3', '#ffb983', '#ffd685', '#ffd9a0'] },
  { id: 'green-phosphor', bg: '#020a03', fg: '#4dfa7b', green: '#9dffb4', blue: '#6ff7c0', yellow: '#d0ff8a', red: '#ff8a5c', dim: '#2f8f48', cyan: '#7dffd8',
    ansi: ['#0f3a18', '#ff8a5c', '#9dffb4', '#d0ff8a', '#6ff7c0', '#b8ff9a', '#7dffd8', '#4dfa7b', '#2f8f48', '#ffa982', '#c4ffd2', '#e2ffb0', '#9dffd6', '#d3ffbd', '#a8ffe6', '#b0ffc4'] },
  { id: 'solarized-dark', bg: '#002b36', fg: '#93a1a1', green: '#859900', blue: '#268bd2', yellow: '#b58900', red: '#dc322f', dim: '#586e75', cyan: '#2aa198',
    ansi: ['#073642', '#dc322f', '#859900', '#b58900', '#268bd2', '#d33682', '#2aa198', '#eee8d5', '#586e75', '#cb4b16', '#93a1a1', '#b58900', '#839496', '#6c71c4', '#2aa198', '#fdf6e3'] },
  { id: 'solarized-light', bg: '#fdf6e3', fg: '#586e75', green: '#859900', blue: '#268bd2', yellow: '#b58900', red: '#dc322f', dim: '#93a1a1', cyan: '#2aa198',
    ansi: ['#073642', '#dc322f', '#859900', '#b58900', '#268bd2', '#d33682', '#2aa198', '#eee8d5', '#93a1a1', '#cb4b16', '#586e75', '#b58900', '#657b83', '#6c71c4', '#2aa198', '#002b36'] },
  { id: 'gruvbox', bg: '#282828', fg: '#ebdbb2', green: '#b8bb26', blue: '#83a598', yellow: '#fabd2f', red: '#fb4934', dim: '#928374', cyan: '#8ec07c',
    ansi: ['#282828', '#cc241d', '#98971a', '#d79921', '#458588', '#b16286', '#689d6a', '#a89984', '#928374', '#fb4934', '#b8bb26', '#fabd2f', '#83a598', '#d3869b', '#8ec07c', '#ebdbb2'] },
  { id: 'nord', bg: '#2e3440', fg: '#d8dee9', green: '#a3be8c', blue: '#81a1c1', yellow: '#ebcb8b', red: '#bf616a', dim: '#7b88a1', cyan: '#88c0d0',
    ansi: ['#3b4252', '#bf616a', '#a3be8c', '#ebcb8b', '#81a1c1', '#b48ead', '#88c0d0', '#e5e9f0', '#4c566a', '#bf616a', '#a3be8c', '#ebcb8b', '#81a1c1', '#b48ead', '#8fbcbb', '#eceff4'] },
  { id: 'dracula', bg: '#282a36', fg: '#f8f8f2', green: '#50fa7b', blue: '#bd93f9', yellow: '#f1fa8c', red: '#ff5555', dim: '#6272a4', cyan: '#8be9fd',
    ansi: ['#21222c', '#ff5555', '#50fa7b', '#f1fa8c', '#bd93f9', '#ff79c6', '#8be9fd', '#f8f8f2', '#6272a4', '#ff6e6e', '#69ff94', '#ffffa5', '#d6acff', '#ff92df', '#a4ffff', '#ffffff'] },
  { id: 'tomorrow-night', bg: '#1d1f21', fg: '#c5c8c6', green: '#b5bd68', blue: '#81a2be', yellow: '#f0c674', red: '#cc6666', dim: '#969896', cyan: '#8abeb7',
    ansi: ['#1d1f21', '#cc6666', '#b5bd68', '#f0c674', '#81a2be', '#b294bb', '#8abeb7', '#c5c8c6', '#969896', '#d54e53', '#b9ca4a', '#e7c547', '#7aa6da', '#c397d8', '#70c0b1', '#eaeaea'] },
  { id: 'paper', bg: '#f6f3ea', fg: '#2b2a26', green: '#3d7a2a', blue: '#2a5d9a', yellow: '#8a6400', red: '#b3301c', dim: '#8a857a', cyan: '#1f6f7a',
    ansi: ['#2b2a26', '#b3301c', '#3d7a2a', '#8a6400', '#2a5d9a', '#8e3a8a', '#1f6f7a', '#d8d3c4', '#8a857a', '#d0452e', '#4e9636', '#a87b00', '#3a73b8', '#a84ea3', '#2a8a97', '#4a4740'] },
  { id: 'high-contrast', bg: '#000000', fg: '#ffffff', green: '#00ff66', blue: '#5cb8ff', yellow: '#ffee00', red: '#ff4040', dim: '#bbbbbb', cyan: '#00ffff',
    ansi: ['#000000', '#ff4040', '#00ff66', '#ffee00', '#5cb8ff', '#ff66ff', '#00ffff', '#ffffff', '#bbbbbb', '#ff7070', '#66ff99', '#ffff66', '#99d6ff', '#ff99ff', '#99ffff', '#ffffff'] },
];

/** Applies an interface theme to the whole document. */
export function applyUITheme(theme: UITheme) {
  document.documentElement.dataset.theme = theme;
  document.documentElement.dataset.skin = skinOf(theme);
}
