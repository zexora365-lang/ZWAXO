
import { Pressable, StyleSheet, Text, View } from 'react-native';
import Animated, {
  useSharedValue,
  useAnimatedStyle,
  withSpring,
} from 'react-native-reanimated';

import { radius } from '../design-system';

export type TabName =
  | 'Home'
  | 'Explore'
  | 'Create'
  | 'Messages'
  | 'World';

type BottomTabBarProps = {
  activeTab: TabName;
  onTabPress: (tab: TabName) => void;
};

const tabs: {
  name: TabName;
  icon: string;
  label: string;
}[] = [
  { name: 'Home', icon: '⌂', label: 'Home' },
  { name: 'Explore', icon: '⌕', label: 'Explore' },
  { name: 'Create', icon: '+', label: 'Create' },
  { name: 'Messages', icon: '✉', label: 'Messages' },
  { name: 'World', icon: '◎', label: 'My World' },
];

function TabButton({
  icon,
  label,
  active,
  onPress,
}: {
  icon: string;
  label: string;
  active: boolean;
  onPress: () => void;
}) {
  const scale = useSharedValue(1);

  const animatedStyle = useAnimatedStyle(() => ({
    transform: [{ scale: scale.value }],
  }));

  return (
    <Pressable
      accessibilityRole="button"
      accessibilityLabel={label}
      accessibilityState={{ selected: active }}
      onPress={onPress}
      onPressIn={() => {
        scale.value = withSpring(0.9);
      }}
      onPressOut={() => {
        scale.value = withSpring(1);
      }}
      style={styles.tab}
    >
      <Animated.View style={[styles.tabContent, animatedStyle]}>
        <Text style={[styles.icon, active && styles.activeIcon]}>
          {icon}
        </Text>

        <Text style={[styles.label, active && styles.activeLabel]}>
          {label}
        </Text>
      </Animated.View>
    </Pressable>
  );
}

export default function BottomTabBar({
  activeTab,
  onTabPress,
}: BottomTabBarProps) {
  return (
    <View style={styles.container}>
      <View style={styles.bar}>
        {tabs.map((tab) => (
          <TabButton
            key={tab.name}
            icon={tab.icon}
            label={tab.label}
            active={activeTab === tab.name}
            onPress={() => onTabPress(tab.name)}
          />
        ))}
      </View>
    </View>
  );
}

const styles = StyleSheet.create({
  container: {
    paddingHorizontal: 16,
    paddingBottom: 10,
    paddingTop: 8,
    backgroundColor: 'rgba(7, 9, 20, 0.94)',
  },
  bar: {
    minHeight: 68,
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-around',
    borderRadius: radius.xxl,
    borderWidth: 1,
    borderColor: 'rgba(255,255,255,0.13)',
    backgroundColor: 'rgba(255,255,255,0.07)',
    paddingHorizontal: 4,
  },
  tab: {
    flex: 1,
    alignItems: 'center',
    justifyContent: 'center',
    minHeight: 60,
  },
  tabContent: {
    alignItems: 'center',
    justifyContent: 'center',
    gap: 4,
  },
  icon: {
    fontSize: 23,
    color: '#8990AC',
  },
  activeIcon: {
    color: '#A995FF',
  },
  label: {
    fontSize: 10,
    color: '#8990AC',
    fontWeight: '500',
  },
  activeLabel: {
    color: '#A995FF',
    fontWeight: '700',
  },
});
