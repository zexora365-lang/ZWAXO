
import {
  StyleSheet,
  View,
  type ViewStyle,
} from 'react-native';

type AuroraGlowProps = {
  color?: string;
  size?: number;
  opacity?: number;
  style?: ViewStyle;
};

export default function AuroraGlow({
  color = '#8065FF',
  size = 220,
  opacity = 0.16,
  style,
}: AuroraGlowProps) {
  return (
    <View
      pointerEvents="none"
      style={[
        styles.glow,
        {
          width: size,
          height: size,
          borderRadius: size / 2,
          backgroundColor: color,
          opacity,
        },
        style,
      ]}
    />
  );
}

const styles = StyleSheet.create({
  glow: {
    position: 'absolute',
  },
});
