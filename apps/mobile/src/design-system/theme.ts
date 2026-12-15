
import { colors, type ThemeMode } from './colors';
import { spacing, layout } from './spacing';
import { typography } from './typography';
import { radius, elevation } from './radius';

export const createTheme = (mode: ThemeMode) => ({
  mode,
  colors: colors[mode],
  spacing,
  layout,
  typography,
  radius,
  elevation,
});

export type AppTheme = ReturnType<typeof createTheme>;

export const darkTheme = createTheme('dark');
export const lightTheme = createTheme('light');
