export const colors = {
  dark: {
    background: '#070914',
    backgroundSecondary: '#0B1022',

    surface: 'rgba(255,255,255,0.075)',
    surfaceElevated: 'rgba(255,255,255,0.11)',

    border: 'rgba(255,255,255,0.15)',
    borderStrong: 'rgba(255,255,255,0.24)',

    textPrimary: '#F7F8FF',
    textSecondary: '#A6ADC7',
    textMuted: '#747D9C',

    violet: '#A995FF',
    violetBright: '#8065FF',
    cyan: '#49C9F3',
    magenta: '#D56CFF',

    success: '#45D6A0',
    warning: '#FFC66D',
    danger: '#FF718A',
  },

  light: {
    background: '#F1F3FF',
    backgroundSecondary: '#E8ECFF',

    surface: 'rgba(255,255,255,0.68)',
    surfaceElevated: 'rgba(255,255,255,0.88)',

    border: 'rgba(90,90,160,0.15)',
    borderStrong: 'rgba(90,90,160,0.25)',

    textPrimary: '#17172D',
    textSecondary: '#656984',
    textMuted: '#858BA6',

    violet: '#6853D9',
    violetBright: '#5740CC',
    cyan: '#168DBD',
    magenta: '#B34FD4',

    success: '#168B64',
    warning: '#A76B12',
    danger: '#D44763',
  },
} as const;

export type ThemeMode = keyof typeof colors;

export type ThemeColors = typeof colors.dark;