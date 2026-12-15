
import type { ReactNode } from 'react';

import {
  StyleSheet,
  View,
  type StyleProp,
  type ViewStyle,
} from 'react-native';

import { BlurView } from 'expo-blur';

import type { AppTheme } from '../../design-system';

export type GlassSurfaceProps = {
  children: ReactNode;
  theme: AppTheme;
  intensity?: number;
  style?: StyleProp<ViewStyle>;
  borderColor?: string;
};

export default function GlassSurface({
  children,
  theme,
  intensity = 28,
  style,
  borderColor,
}: GlassSurfaceProps) {
  const tint = theme.mode === 'dark' ? 'dark' : 'light';

  return (
    <View
      style={[
        styles.container,
        {
          backgroundColor: theme.colors.surface,
          borderColor: borderColor ?? theme.colors.border,
          borderRadius: theme.radius.xl,
        },
        style,
      ]}
    >
      <BlurView
        pointerEvents="none"
        tint={tint}
        intensity={intensity}
        style={StyleSheet.absoluteFill}
      />

      <View
        pointerEvents="none"
        style={[
          StyleSheet.absoluteFill,
          {
            backgroundColor: theme.colors.surface,
          },
        ]}
      />

      <View style={styles.content}>
        {children}
      </View>
    </View>
  );
}

const styles = StyleSheet.create({
  container: {
    position: 'relative',
    overflow: 'hidden',
    borderWidth: 1,
  },

  content: {
    position: 'relative',
    zIndex: 1,
  },
});
