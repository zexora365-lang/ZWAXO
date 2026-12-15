
import { useEffect } from 'react';

import {
  StyleSheet,
  View,
  type StyleProp,
  type ViewStyle,
} from 'react-native';

import { LinearGradient } from 'expo-linear-gradient';

import Animated, {
  cancelAnimation,
  useAnimatedStyle,
  useSharedValue,
  withRepeat,
  withTiming,
} from 'react-native-reanimated';

type AnimatedAuroraBackgroundProps = {
  children: React.ReactNode;
  style?: StyleProp<ViewStyle>;
};

export default function AnimatedAuroraBackground({
  children,
  style,
}: AnimatedAuroraBackgroundProps) {
  const movement = useSharedValue(0);

  useEffect(() => {
    movement.value = withRepeat(
      withTiming(1, { duration: 12000 }),
      -1,
      true,
    );

    return () => {
      cancelAnimation(movement);
    };
  }, [movement]);

  const violetStyle = useAnimatedStyle(() => ({
    transform: [
      { translateX: movement.value * 35 },
      { translateY: movement.value * 22 },
    ],
  }));

  const cyanStyle = useAnimatedStyle(() => ({
    transform: [
      { translateX: movement.value * -28 },
      { translateY: movement.value * -18 },
    ],
  }));

  return (
    <View style={[styles.container, style]}>
      <LinearGradient
        colors={['#070914', '#10112D', '#171039', '#080B1B']}
        locations={[0, 0.35, 0.68, 1]}
        start={{ x: 0, y: 0 }}
        end={{ x: 1, y: 1 }}
        style={StyleSheet.absoluteFill}
      />

      <Animated.View style={[styles.glow, styles.violetGlow, violetStyle]} />
      <Animated.View style={[styles.glow, styles.cyanGlow, cyanStyle]} />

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
    width: 260,
    height: 260,
    borderRadius: 130,
  },
  violetGlow: {
    top: -120,
    right: -100,
    backgroundColor: 'rgba(128, 101, 255, 0.20)',
  },
  cyanGlow: {
    top: '42%',
    left: -180,
    backgroundColor: 'rgba(73, 201, 243, 0.14)',
  },
  content: {
    flex: 1,
  },
});
