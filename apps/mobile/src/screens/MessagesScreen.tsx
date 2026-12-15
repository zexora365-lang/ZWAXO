
import {
  ScrollView,
  StyleSheet,
  Text,
  View,
} from 'react-native';

import { AnimatedGlassSurface } from '../components/glass';
import ScreenContainer from './ScreenContainer';
import ScreenHeader from '../components/ScreenHeader';
import { darkTheme, spacing } from '../design-system';

const conversations = [
  {
    name: 'ZWAXO Community',
    message: 'Welcome to a world beyond social media.',
    time: 'Now',
    initials: 'Z',
    unread: true,
  },
  {
    name: 'Your creative network',
    message: 'Your next collaboration could start here.',
    time: 'Today',
    initials: 'C',
    unread: false,
  },
  {
    name: 'Learning Circle',
    message: 'Discover something new today.',
    time: 'Yesterday',
    initials: 'L',
    unread: false,
  },
];

export default function MessagesScreen() {
  return (
    <ScreenContainer>
      <ScrollView
        showsVerticalScrollIndicator={false}
        contentContainerStyle={styles.content}
      >
        <ScreenHeader
          title="Messages"
          subtitle="Conversations and connections."
        />

        <Text style={styles.headline}>Your conversations.</Text>
        <Text style={styles.description}>
          Meaningful connections begin with meaningful conversations.
        </Text>

        <View style={styles.list}>
          {conversations.map((conversation) => (
            <AnimatedGlassSurface
              key={conversation.name}
              theme={darkTheme}
              style={styles.conversation}
            >
              <View style={styles.avatar}>
                <Text style={styles.avatarText}>
                  {conversation.initials}
                </Text>
              </View>

              <View style={styles.details}>
                <View style={styles.nameRow}>
                  <Text style={styles.name}>
                    {conversation.name}
                  </Text>
                  <Text style={styles.time}>
                    {conversation.time}
                  </Text>
                </View>

                <Text
                  style={styles.message}
                  numberOfLines={2}
                >
                  {conversation.message}
                </Text>
              </View>

              {conversation.unread ? (
                <View style={styles.unreadDot} />
              ) : null}
            </AnimatedGlassSurface>
          ))}
        </View>

        <Text style={styles.notice}>
          Conversation previews are sample content. Real messaging will
          be connected to the ZWAXO backend in a later development step.
        </Text>
      </ScrollView>
    </ScreenContainer>
  );
}

const styles = StyleSheet.create({
  content: {
    padding: spacing.base,
    paddingTop: 16,
    paddingBottom: 36,
  },
  headline: {
    color: '#F7F8FF',
    fontSize: 27,
    fontWeight: '800',
    marginTop: 24,
  },
  description: {
    color: '#A6ADC7',
    fontSize: 14,
    lineHeight: 22,
    marginTop: 9,
    marginBottom: 24,
  },
  list: {
    gap: 12,
  },
  conversation: {
    minHeight: 92,
    padding: 14,
    flexDirection: 'row',
    alignItems: 'center',
    gap: 12,
  },
  avatar: {
    width: 48,
    height: 48,
    borderRadius: 18,
    backgroundColor: 'rgba(169,149,255,0.22)',
    borderWidth: 1,
    borderColor: 'rgba(169,149,255,0.35)',
    alignItems: 'center',
    justifyContent: 'center',
  },
  avatarText: {
    color: '#C8BBFF',
    fontSize: 20,
    fontWeight: '800',
  },
  details: {
    flex: 1,
    gap: 7,
  },
  nameRow: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    gap: 8,
  },
  name: {
    color: '#F7F8FF',
    fontSize: 13,
    fontWeight: '700',
    flexShrink: 1,
  },
  time: {
    color: '#747D9C',
    fontSize: 10,
  },
  message: {
    color: '#A6ADC7',
    fontSize: 11,
    lineHeight: 17,
  },
  unreadDot: {
    width: 8,
    height: 8,
    borderRadius: 4,
    backgroundColor: '#49C9F3',
  },
  notice: {
    color: '#747D9C',
    fontSize: 11,
    lineHeight: 18,
    marginTop: 24,
  },
});
