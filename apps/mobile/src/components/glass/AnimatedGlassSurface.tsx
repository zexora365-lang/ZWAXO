
import { useCallback } from 'react';

import {
  Pressable,
  StyleSheet,
  type StyleProp,
  type ViewStyle,
} from 'react-native';

import Animated, {
  useSharedValue,
  useAnimatedStyle,
  withSpring,
} from 'react-native-reanimated';

import GlassSurface from './GlassSurface';

import type { AppTheme } from '../../design-system';

type AnimatedGlassSurfaceProps = {
  children: React.ReactNode;
  theme: AppTheme;
  intensity?: number;
  borderColor?: string;
  onPress?: () => void;
  disabled?: boolean;
  accessibilityLabel?: string;
  style?: StyleProp<ViewStyle>;
};

export default function AnimatedGlassSurface({
  children,
  theme,
  intensity = 28,
  borderColor,
  onPress,
  disabled = false,
  accessibilityLabel,
  style,
}: AnimatedGlassSurfaceProps) {
  const scale = useSharedValue(1);

  const animatedStyle = useAnimatedStyle(() => ({
    transform: [{ scale: scale.value }],
  }));

  const handlePressIn = useCallback(() => {
    scale.value = withSpring(0.985, {
      damping: 18,
      stiffness: 260,
      mass: 0.7,
    });
  }, [scale]);

  const handlePressOut = useCallback(() => {
    scale.value = withSpring(1, {
      damping: 18,
      stiffness: 260,
      mass: 0.7,
    });
  }, [scale]);

  return (
    <Pressable
      disabled={disabled || !onPress}
      onPress={onPress}
      onPressIn={handlePressIn}
      onPressOut={handlePressOut}
      accessible={Boolean(onPress)}
      accessibilityRole={onPress ? 'button' : undefined}
      accessibilityLabel={accessibilityLabel}
    >
      <Animated.View
        style={[
          styles.container,
          animatedStyle,
          style,
        ]}
      >
        <GlassSurface
          theme={theme}
          intensity={intensity}
          borderColor={borderColor}
        >
          {children}
        </GlassSurface>
      </Animated.View>
    </Pressable>
  );
}

const styles = StyleSheet.create({
  container: {
    width: '100%',
  },
});
