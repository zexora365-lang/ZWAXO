
import type { ReactNode } from 'react';

import {
  StyleSheet,
  View,
  type StyleProp,
  type ViewStyle,
} from 'react-native';

import { LinearGradient } from 'expo-linear-gradient';

type AuroraBackgroundProps = {
  children: ReactNode;
  style?: StyleProp<ViewStyle>;
};

export default function AuroraBackground({
  children,
  style,
}: AuroraBackgroundProps) {
  return (
    <View style={[styles.container, style]}>
      <LinearGradient
        colors={[
          '#070914',
          '#10112D',
          '#171039',
          '#080B1B',
        ]}
        locations={[0, 0.35, 0.68, 1]}
        start={{ x: 0, y: 0 }}
        end={{ x: 1, y: 1 }}
        style={StyleSheet.absoluteFill}
      />

      <View style={[styles.glow, styles.violetGlow]} />
      <View style={[styles.glow, styles.cyanGlow]} />
      <View style={[styles.glow, styles.magentaGlow]} />

      <View style={styles.content}>
        {children}
      </View>
    </View>
  );
}

const styles = StyleSheet.create({
  container: {
    flex: 1,
    backgroundColor: '#070914',
    overflow: 'hidden',
  },
  glow: {
    position: 'absolute',
    width: 240,
    height: 240,
    borderRadius: 120,
  },
  violetGlow: {
    top: -110,
    right: -100,
    backgroundColor: 'rgba(128, 101, 255, 0.13)',
  },
  cyanGlow: {
    top: '38%',
    left: -170,
    backgroundColor: 'rgba(73, 201, 243, 0.09)',
  },
  magentaGlow: {
    bottom: -150,
    right: -80,
    backgroundColor: 'rgba(213, 108, 255, 0.10)',
  },
  content: {
    flex: 1,
  },
});
