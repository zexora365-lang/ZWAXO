
import type { ReactNode } from 'react';

import {
  StyleSheet,
  View,
  type StyleProp,
  type ViewStyle,
} from 'react-native';

import {
  AnimatedAuroraBackground,
} from '../components/glass';

type ScreenContainerProps = {
  children: ReactNode;
  style?: StyleProp<ViewStyle>;
};

export default function ScreenContainer({
  children,
  style,
}: ScreenContainerProps) {
  return (
    <AnimatedAuroraBackground>
      <View style={[styles.container, style]}>
        {children}
      </View>
    </AnimatedAuroraBackground>
  );
}

const styles = StyleSheet.create({
  container: {
    flex: 1,
  },
});
