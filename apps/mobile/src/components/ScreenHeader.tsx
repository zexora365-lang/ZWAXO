
import {
  StyleSheet,
  Text,
  View,
  Pressable,
} from 'react-native';

import { darkTheme } from '../design-system';

type ScreenHeaderProps = {
  title: string;
  subtitle?: string;
  showAvatar?: boolean;
  onAvatarPress?: () => void;
};

export default function ScreenHeader({
  title,
  subtitle,
  showAvatar = true,
  onAvatarPress,
}: ScreenHeaderProps) {
  const theme = darkTheme;

  return (
    <View style={styles.container}>
      <View style={styles.textContainer}>
        <Text style={[styles.title, { color: theme.colors.textPrimary }]}>
          {title}
        </Text>

        {subtitle ? (
          <Text style={[styles.subtitle, { color: theme.colors.textSecondary }]}>
            {subtitle}
          </Text>
        ) : null}
      </View>

      {showAvatar ? (
        <Pressable
          accessibilityRole="button"
          accessibilityLabel="Open your profile"
          onPress={onAvatarPress}
          style={styles.avatar}
        >
          <Text style={styles.avatarText}>Z</Text>
        </Pressable>
      ) : null}
    </View>
  );
}

const styles = StyleSheet.create({
  container: {
    minHeight: 58,
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    marginBottom: 20,
  },
  textContainer: {
    flex: 1,
  },
  title: {
    fontSize: 25,
    fontWeight: '700',
    letterSpacing: -0.6,
  },
  subtitle: {
    fontSize: 13,
    marginTop: 4,
  },
  avatar: {
    width: 44,
    height: 44,
    borderRadius: 22,
    alignItems: 'center',
    justifyContent: 'center',
    backgroundColor: 'rgba(169,149,255,0.18)',
    borderWidth: 1,
    borderColor: 'rgba(169,149,255,0.4)',
  },
  avatarText: {
    color: '#C8BBFF',
    fontSize: 18,
    fontWeight: '700',
  },
});
